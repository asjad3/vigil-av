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
use tao::window::{Theme, WindowBuilder};
use wry::{WebView, WebViewBuilder};

type Rgba = (u8, u8, u8, u8);
/// The page's own backgrounds (`--sk-fill-tertiary` light, `--sk-fill` dark), so the window never flashes white.
const LIGHT_BG: Rgba = (245, 245, 247, 255);
const DARK_BG: Rgba = (0, 0, 0, 255);

/// With a transparent title bar the page runs under it, so the host adds an invisible strip
/// that drags (and, on double-click, zooms) the window. It paints nothing.
const TITLEBAR_JS: &str = r"
document.addEventListener('DOMContentLoaded', () => {
  const bar = document.createElement('div');
  bar.setAttribute('aria-hidden', 'true');
  bar.style.cssText = 'position:fixed;top:0;left:0;right:0;height:28px;z-index:2147483647;-webkit-user-select:none';
  bar.addEventListener('mousedown', (e) => {
    if (e.button === 0) window.ipc.postMessage(e.detail === 2 ? 'zoom' : 'drag');
  });
  document.documentElement.appendChild(bar);
});
";

enum UserEvent {
    DragWindow,
    ToggleZoom,
}

fn background(theme: Theme) -> Rgba {
    match theme {
        Theme::Dark => DARK_BG,
        _ => LIGHT_BG,
    }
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
    let bound = ui::bind(intel, 0)?;
    let port = bound.port();
    let url = format!("http://127.0.0.1:{port}/");
    std::thread::spawn(move || bound.run());

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("Vigil")
        .with_inner_size(LogicalSize::new(720.0, 760.0))
        .with_min_inner_size(LogicalSize::new(520.0, 560.0))
        .with_titlebar_transparent(true)
        .with_fullsize_content_view(true)
        .with_title_hidden(true)
        .with_visible(false)
        .build(&event_loop)
        .map_err(|e| anyhow!("cannot create the window: {e}"))?;
    let bg = background(window.theme());
    window.set_background_color(Some(bg));

    let origin = format!("http://127.0.0.1:{port}/");
    let webview: WebView = WebViewBuilder::new()
        .with_url(&url)
        .with_background_color(bg)
        .with_initialization_script(TITLEBAR_JS)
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
                event: WindowEvent::ThemeChanged(theme),
                ..
            } => {
                let bg = background(theme);
                window.set_background_color(Some(bg));
                let _ = webview.set_background_color(bg);
            }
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
