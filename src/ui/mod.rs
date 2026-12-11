//! 桌面窗口：使用 WebView2（Windows）/ WKWebView（macOS）承载本地控制台。
//!
//! 服务端在独立线程运行；关闭窗口即退出进程（守护线程随进程结束）。

use tao::dpi::{LogicalSize, PhysicalPosition as TaoPhysicalPosition, Position as TaoPosition};
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::window::WindowBuilder;
use wry::dpi::{PhysicalPosition, PhysicalSize, Position, Size};
use wry::{Rect, WebContext, WebViewBuilder};

fn full_bounds(size: tao::dpi::PhysicalSize<u32>) -> Rect {
    Rect {
        position: Position::Physical(PhysicalPosition::new(0, 0)),
        size: Size::Physical(PhysicalSize::new(size.width, size.height)),
    }
}

/// 打开桌面窗口并进入事件循环；仅在初始化失败时返回错误。
pub fn run_window(url: &str) -> anyhow::Result<()> {
    let event_loop = EventLoop::new();
    let monitor = event_loop
        .primary_monitor()
        .or_else(|| event_loop.available_monitors().next());
    let (width, height) = match monitor.as_ref() {
        Some(monitor) => {
            let scale = monitor.scale_factor();
            let logical_w = monitor.size().width as f64 / scale;
            let logical_h = monitor.size().height as f64 / scale;
            (
                1280.0_f64.min((logical_w - 64.0).max(720.0)),
                860.0_f64.min((logical_h - 96.0).max(480.0)),
            )
        }
        None => (1280.0, 860.0),
    };
    let window = WindowBuilder::new()
        .with_title("GuardShell · SSH 安全面板")
        .with_inner_size(LogicalSize::new(width, height))
        .with_min_inner_size(LogicalSize::new(width.min(960.0), height.min(600.0)))
        .build(&event_loop)?;
    if let Some(monitor) = monitor {
        let outer = window.outer_size();
        let position = monitor.position();
        let size = monitor.size();
        let x = position.x + ((size.width as i32 - outer.width as i32) / 2).max(0);
        let y = position.y + ((size.height as i32 - outer.height as i32) / 2).max(0);
        window.set_outer_position(TaoPosition::Physical(TaoPhysicalPosition::new(x, y)));
    }

    let data_dir = dirs::data_dir().map(|base| {
        let dir = base.join("guardshell").join("webview");
        let _ = std::fs::create_dir_all(&dir);
        dir
    });
    let initial = window.inner_size();
    let mut context = WebContext::new(data_dir);
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_url(url)
        .with_bounds(full_bounds(initial))
        .build(&window)?;

    // webview 与 web context 必须在事件循环存活期间保持存在。
    let webview = Some(webview);
    let context = Some(context);
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent { event, .. } = &event {
            match event {
                WindowEvent::CloseRequested => *control_flow = ControlFlow::Exit,
                WindowEvent::Resized(size) => {
                    if let Some(view) = webview.as_ref() {
                        let _ = view.set_bounds(full_bounds(*size));
                    }
                }
                _ => {}
            }
        }
        let _ = (&webview, &context);
    });
}
