use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};

/// Events emitted by the Windows system tray icon to the UI event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    OpenWindow,
    ToggleBypass,
    Quit,
}

/// Handle to the running Windows system tray icon thread.
pub struct TrayHandle {
    #[cfg(windows)]
    hwnd_raw: usize,
    thread: Option<JoinHandle<()>>,
}

impl TrayHandle {
    /// Start the system tray icon on a background Win32 message-pump thread.
    #[cfg(windows)]
    pub fn spawn(tx: Sender<TrayEvent>) -> Self {
        use std::sync::mpsc;
        let (hwnd_tx, hwnd_rx) = mpsc::channel::<usize>();
        let thread = thread::Builder::new()
            .name("zeno-tray".into())
            .spawn(move || {
                run_tray_loop(tx, hwnd_tx);
            })
            .ok();
        let hwnd_raw = hwnd_rx.recv().unwrap_or(0);
        Self { hwnd_raw, thread }
    }

    #[cfg(not(windows))]
    pub fn spawn(_tx: Sender<TrayEvent>) -> Self {
        Self { thread: None }
    }

    /// Update the tray tooltip to reflect current bypass state.
    #[cfg(windows)]
    pub fn set_active(&self, active: bool) {
        if self.hwnd_raw == 0 {
            return;
        }
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};
        const WM_ZENO_UPDATE_STATE: u32 = WM_APP + 1;
        // SAFETY: `self.hwnd_raw` is the valid message window handle owned by `zeno-tray`.
        unsafe {
            PostMessageW(
                self.hwnd_raw as *mut _,
                WM_ZENO_UPDATE_STATE,
                usize::from(active),
                0,
            );
        }
    }

    #[cfg(not(windows))]
    pub fn set_active(&self, _active: bool) {}
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.hwnd_raw != 0 {
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
            // SAFETY: Posts WM_CLOSE to cleanly remove the tray icon and exit the message loop.
            unsafe {
                PostMessageW(self.hwnd_raw as *mut _, WM_CLOSE, 0, 0);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(windows)]
fn run_tray_loop(tx: Sender<TrayEvent>, hwnd_tx: std::sync::mpsc::Sender<usize>) {
    use std::cell::Cell;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DispatchMessageW, GetCursorPos, GetMessageW, IDI_APPLICATION, LoadIconW, MF_STRING, MSG,
        PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE,
        WM_COMMAND, WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 10;
    const WM_ZENO_UPDATE_STATE: u32 = WM_APP + 1;
    const IDM_OPEN: usize = 1001;
    const IDM_TOGGLE: usize = 1002;
    const IDM_QUIT: usize = 1003;

    thread_local! {
        static TRAY_TX: std::cell::RefCell<Option<Sender<TrayEvent>>> = const { std::cell::RefCell::new(None) };
        static TRAY_ACTIVE: Cell<bool> = const { Cell::new(false) };
        static TASKBAR_CREATED_MSG: Cell<u32> = const { Cell::new(0) };
    }

    TRAY_TX.with(|c| *c.borrow_mut() = Some(tx));

    fn fill_tip(nid: &mut NOTIFYICONDATAW, text: &str) {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.truncate(127);
        nid.szTip.fill(0);
        for (i, u) in units.into_iter().enumerate() {
            nid.szTip[i] = u;
        }
    }

    unsafe fn add_or_modify(hwnd: HWND, msg: u32, active: bool) {
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            // Resource ID 1 is `1 ICON "zeno.ico"` from app.rc (MAKEINTRESOURCEW(1)); fall back to IDI_APPLICATION.
            #[allow(clippy::manual_dangling_ptr)]
            let mut hicon = LoadIconW(hinst, 1usize as *const u16);
            if hicon.is_null() {
                hicon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            }
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_CALLBACK;
            nid.hIcon = hicon;
            fill_tip(
                &mut nid,
                if active {
                    "Zeno — Bypass is on"
                } else {
                    "Zeno — Off"
                },
            );
            Shell_NotifyIconW(msg, &nid);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let tb_msg = TASKBAR_CREATED_MSG.with(|c| c.get());
        if tb_msg != 0 && msg == tb_msg {
            let active = TRAY_ACTIVE.with(|c| c.get());
            // SAFETY: Re-registers tray icon when explorer.exe restarts.
            unsafe { add_or_modify(hwnd, NIM_ADD, active) };
            return 0;
        }

        match msg {
            WM_ZENO_UPDATE_STATE => {
                let active = wparam != 0;
                TRAY_ACTIVE.with(|c| c.set(active));
                // SAFETY: Updates existing tray icon tooltip.
                unsafe { add_or_modify(hwnd, NIM_MODIFY, active) };
                0
            }
            WM_TRAY_CALLBACK => {
                let event = lparam as u32;
                if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                    TRAY_TX.with(|c| {
                        if let Some(ref tx) = *c.borrow() {
                            let _ = tx.send(TrayEvent::OpenWindow);
                        }
                    });
                } else if event == WM_RBUTTONUP {
                    // SAFETY: Creates and shows a native Win32 popup menu at the cursor position.
                    unsafe {
                        let menu = CreatePopupMenu();
                        if !menu.is_null() {
                            let active = TRAY_ACTIVE.with(|c| c.get());
                            let toggle_lbl: Vec<u16> =
                                (if active { "Turn off\0" } else { "Turn on\0" })
                                    .encode_utf16()
                                    .collect();
                            let open_lbl: Vec<u16> = "Open Zeno\0".encode_utf16().collect();
                            let quit_lbl: Vec<u16> = "Quit\0".encode_utf16().collect();
                            AppendMenuW(menu, MF_STRING, IDM_TOGGLE, toggle_lbl.as_ptr());
                            AppendMenuW(menu, MF_STRING, IDM_OPEN, open_lbl.as_ptr());
                            AppendMenuW(menu, MF_STRING, IDM_QUIT, quit_lbl.as_ptr());

                            let mut pt = POINT { x: 0, y: 0 };
                            GetCursorPos(&mut pt);
                            SetForegroundWindow(hwnd);
                            TrackPopupMenu(
                                menu,
                                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                                pt.x,
                                pt.y,
                                0,
                                hwnd,
                                std::ptr::null(),
                            );
                            DestroyMenu(menu);
                        }
                    }
                }
                0
            }
            WM_COMMAND => {
                let id = wparam & 0xFFFF;
                TRAY_TX.with(|c| {
                    if let Some(ref tx) = *c.borrow() {
                        match id {
                            IDM_OPEN => {
                                let _ = tx.send(TrayEvent::OpenWindow);
                            }
                            IDM_TOGGLE => {
                                let _ = tx.send(TrayEvent::ToggleBypass);
                            }
                            IDM_QUIT => {
                                let _ = tx.send(TrayEvent::Quit);
                            }
                            _ => {}
                        }
                    }
                });
                0
            }
            WM_CLOSE => {
                // SAFETY: Removes tray icon and destroys hidden window cleanly.
                unsafe {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = hwnd;
                    nid.uID = 1;
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    PostQuitMessage(0);
                }
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    // SAFETY: Standard Win32 hidden message-window creation and message loop.
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        let cls_name: Vec<u16> = "ZenoTrayWindowClass\0".encode_utf16().collect();
        let tb_name: Vec<u16> = "TaskbarCreated\0".encode_utf16().collect();
        TASKBAR_CREATED_MSG.with(|c| c.set(RegisterWindowMessageW(tb_name.as_ptr())));

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: cls_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            cls_name.as_ptr(),
            cls_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );

        let _ = hwnd_tx.send(hwnd as usize);
        if hwnd.is_null() {
            return;
        }

        add_or_modify(hwnd, NIM_ADD, false);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
