//! `vigil app`: the UI server on a background thread, shown in a native macOS window
//! (tao for the window, wry for the WebView). Closing the window exits the process.
use crate::ui;
use anyhow::{anyhow, Result};
use muda::{Menu, PredefinedMenuItem, Submenu};
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tao::dpi::LogicalSize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::macos::WindowBuilderExtMacOS;
use tao::window::WindowBuilder;
use window_vibrancy::{apply_vibrancy, NSVisualEffectMaterial};
use wry::{WebView, WebViewBuilder};

/// The window's page always loads from this port when it is free, so `localStorage` survives restarts.
const PREFERRED_PORT: u16 = 47871;

/// Runs before the page: tells it that it lives in the native window, and handles window dragging.
/// With a transparent title bar the page runs under it. The page marks its toolbar and the top of
/// its sidebar with `data-drag`; a press on such an element (but not on a control inside it)
/// drags the window, and a double-click zooms it. `data-nodrag` opts an element out.
const INIT_JS: &str = r"
window.__VIGIL_NATIVE__ = true;
document.addEventListener('mousedown', (e) => {
  if (e.button !== 0 || !(e.target instanceof Element)) return;
  if (!e.target.closest('[data-drag]')) return;
  if (e.target.closest('button, a, input, select, textarea, label, summary, [role=button], [data-nodrag]')) return;
  window.ipc.postMessage(e.detail === 2 ? 'zoom' : 'drag');
}, true);
";

enum UserEvent {
    DragWindow,
    ToggleZoom,
}

/// A Finder-launched app gets a minimal PATH: put Homebrew's (and common user) bin dirs in it so
/// clamscan, freshclam, uv and git are found. Existing entries keep their order; duplicates drop.
fn app_path(current: Option<OsString>, home: Option<&Path>) -> OsString {
    let mut dirs: Vec<PathBuf> = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin"]
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if let Some(cur) = &current {
        dirs.extend(std::env::split_paths(cur));
    }
    if let Some(h) = home {
        dirs.push(h.join(".local/bin"));
        dirs.push(h.join(".cargo/bin"));
    }
    let mut seen = Vec::new();
    for d in dirs {
        if !seen.contains(&d) {
            seen.push(d);
        }
    }
    std::env::join_paths(seen).unwrap_or_else(|_| current.unwrap_or_default())
}

/// `~/Developer/vigil-av/vulnerabilities.md` when it exists, else the CLI's usual default.
fn default_intel(home: Option<&Path>) -> PathBuf {
    home.map(|h| h.join("Developer/vigil-av/vulnerabilities.md"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("vulnerabilities.md"))
}

/// Edit and window menus: without them Cmd+C/V/A do nothing in the WebView's text field.
fn build_menu() -> Result<Menu> {
    let menu = Menu::new();
    let app = Submenu::with_items(
        "Vigil",
        true,
        &[
            &PredefinedMenuItem::about(None, None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::hide(None),
            &PredefinedMenuItem::hide_others(None),
            &PredefinedMenuItem::show_all(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::quit(None),
        ],
    )?;
    let edit = Submenu::with_items(
        "Edit",
        true,
        &[
            &PredefinedMenuItem::undo(None),
            &PredefinedMenuItem::redo(None),
            &PredefinedMenuItem::separator(),
            &PredefinedMenuItem::cut(None),
            &PredefinedMenuItem::copy(None),
            &PredefinedMenuItem::paste(None),
            &PredefinedMenuItem::select_all(None),
        ],
    )?;
    let window = Submenu::with_items(
        "Window",
        true,
        &[
            &PredefinedMenuItem::minimize(None),
            &PredefinedMenuItem::maximize(None),
            &PredefinedMenuItem::close_window(None),
        ],
    )?;
    menu.append_items(&[&app, &edit, &window])?;
    window.set_as_windows_menu_for_nsapp();
    Ok(menu)
}

/// Finder gives the app no terminal, so a startup failure would vanish; show it in a dialog.
fn alert(msg: &str) {
    let _ = Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            r#"display alert "Vigil could not start" message (item 1 of argv) as critical"#,
            "-e",
            "end run",
            "--",
            msg,
        ])
        .stdin(Stdio::null())
        .output();
}

pub fn run(intel: Option<PathBuf>) -> Result<()> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let intel = intel.unwrap_or_else(|| default_intel(home.as_deref()));
    let res = start(&intel, home.as_deref());
    if let Err(e) = &res {
        if !std::io::stderr().is_terminal() {
            alert(&format!("{e:#}"));
        }
    }
    res
}

fn start(intel: &Path, home: Option<&Path>) -> Result<()> {
    std::env::set_var("PATH", app_path(std::env::var_os("PATH"), home));
    let bound = ui::bind_preferring(intel, PREFERRED_PORT)?;
    let port = bound.port();
    let url = format!("http://127.0.0.1:{port}/");
    std::thread::spawn(move || bound.run());

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("Vigil")
        .with_inner_size(LogicalSize::new(1120.0, 740.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .with_titlebar_transparent(true)
        .with_fullsize_content_view(true)
        .with_title_hidden(true)
        .with_transparent(true)
        .with_visible(false)
        .build(&event_loop)
        .map_err(|e| anyhow!("cannot create the window: {e}"))?;

    let origin = format!("http://127.0.0.1:{port}/");
    let webview: WebView = WebViewBuilder::new()
        .with_url(&url)
        .with_transparent(true)
        .with_initialization_script(INIT_JS)
        .with_navigation_handler(move |to| to.starts_with(&origin))
        .with_ipc_handler(move |req| {
            let ev = if req.body() == "zoom" {
                UserEvent::ToggleZoom
            } else {
                UserEvent::DragWindow
            };
            let _ = proxy.send_event(ev);
        })
        .build(&window)
        .map_err(|e| anyhow!("cannot create the web view: {e}"))?;
    // The native sidebar material shows through the transparent WebView wherever the page leaves
    // its background clear (the sidebar); the content area paints its own. Applied after the
    // WebView exists: wry installs the WebView as the window's content view, which would drop an
    // effect view added earlier.
    if apply_vibrancy(&window, NSVisualEffectMaterial::Sidebar, None, None).is_err() {
        window.set_background_color(Some((236, 236, 236, 255))); // plain grey instead
    }
    window.set_visible(true);

    let menu = build_menu()?;
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        let _keep_alive = (&webview, &menu);
        match event {
            Event::NewEvents(StartCause::Init) => menu.init_for_nsapp(),
            Event::UserEvent(UserEvent::DragWindow) => {
                let _ = window.drag_window();
            }
            Event::UserEvent(UserEvent::ToggleZoom) => window.set_maximized(!window.is_maximized()),
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *flow = ControlFlow::Exit,
            _ => {}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_gets_homebrew_first_without_duplicates() {
        let p = app_path(
            Some("/usr/bin:/opt/homebrew/bin:/bin".into()),
            Some(Path::new("/Users/x")),
        );
        let dirs: Vec<String> = std::env::split_paths(&p)
            .map(|d| d.display().to_string())
            .collect();
        assert_eq!(
            dirs,
            [
                "/opt/homebrew/bin",
                "/opt/homebrew/sbin",
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "/Users/x/.local/bin",
                "/Users/x/.cargo/bin",
            ]
        );
    }

    #[test]
    fn default_intel_prefers_the_repo_copy() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(
            default_intel(Some(home.path())),
            PathBuf::from("vulnerabilities.md")
        );
        let repo = home.path().join("Developer/vigil-av");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("vulnerabilities.md"), "").unwrap();
        assert_eq!(
            default_intel(Some(home.path())),
            repo.join("vulnerabilities.md")
        );
        assert_eq!(default_intel(None), PathBuf::from("vulnerabilities.md"));
    }
}
