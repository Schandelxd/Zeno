use std::sync::mpsc::Sender;
use std::thread::{self, JoinHandle};

/// Events emitted by the Windows system tray icon to the UI event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    OpenWindow,
    ToggleWindow,
    ToggleBypass,
    BalloonClicked,
    Quit,
}

/// Handle to the running Windows system tray icon thread.
pub struct TrayHandle {
    #[cfg(windows)]
    hwnd_raw: usize,
    #[cfg(windows)]
    removed: std::sync::atomic::AtomicBool,
    thread: Option<JoinHandle<()>>,
}

#[cfg(windows)]
struct BalloonPayload {
    title: String,
    body: String,
}

impl TrayHandle {
    /// Start the system tray icon on a background Win32 message-pump thread.
    /// Waits until the tray window and icon registration (`NIM_ADD`) complete.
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
        Self {
            hwnd_raw,
            removed: std::sync::atomic::AtomicBool::new(false),
            thread,
        }
    }

    #[cfg(not(windows))]
    pub fn spawn(_tx: Sender<TrayEvent>) -> Self {
        Self { thread: None }
    }

    /// Update the tray tooltip to reflect current bypass state.
    #[cfg(windows)]
    pub fn set_active(&self, active: bool) {
        if self.hwnd_raw == 0 || self.removed.load(std::sync::atomic::Ordering::Relaxed) {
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

    /// Show a one-time Windows tray notification balloon ("Zeno is still running in the tray.").
    #[cfg(windows)]
    pub fn show_notice(&self, title: &str, body: &str) {
        if self.hwnd_raw == 0 || self.removed.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};
        const WM_ZENO_SHOW_NOTICE: u32 = WM_APP + 2;
        let payload = Box::new(BalloonPayload {
            title: title.to_owned(),
            body: body.to_owned(),
        });
        let raw = Box::into_raw(payload);
        // SAFETY: Receiver (`wnd_proc`) frees `raw` via `Box::from_raw`. If `PostMessageW` fails, free immediately.
        unsafe {
            if PostMessageW(
                self.hwnd_raw as *mut _,
                WM_ZENO_SHOW_NOTICE,
                0,
                raw as isize,
            ) == 0
            {
                drop(Box::from_raw(raw));
            }
        }
    }

    #[cfg(not(windows))]
    pub fn show_notice(&self, _title: &str, _body: &str) {}

    /// Cleanly remove the tray icon and stop the tray message loop. Idempotent.
    pub fn shutdown(&mut self) {
        #[cfg(windows)]
        if !self.removed.swap(true, std::sync::atomic::Ordering::SeqCst) && self.hwnd_raw != 0 {
            use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
            // SAFETY: Posts WM_CLOSE to remove the tray icon via `NIM_DELETE` and exit the message loop.
            unsafe {
                PostMessageW(self.hwnd_raw as *mut _, WM_CLOSE, 0, 0);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
fn run_tray_loop(tx: Sender<TrayEvent>, hwnd_tx: std::sync::mpsc::Sender<usize>) {
    use std::cell::Cell;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        NIF_GUID, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetMessageW, IDI_APPLICATION, LoadIconW, MF_STRING, MSG,
        PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE,
        WM_COMMAND, WM_DESTROY, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
    };
    use windows_sys::core::GUID;

    // Fixed application tray GUID so orphaned icons from killed processes are deleted before NIM_ADD.
    const ZENO_TRAY_GUID: GUID = GUID {
        data1: 0x7E4A_91B2,
        data2: 0x4C3D,
        data3: 0x4F8A,
        data4: [0x9B, 0x1E, 0x20, 0x26, 0x5A, 0x45, 0x4E, 0x4F],
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 10;
    const WM_ZENO_UPDATE_STATE: u32 = WM_APP + 1;
    const WM_ZENO_SHOW_NOTICE: u32 = WM_APP + 2;
    const IDM_OPEN: usize = 1001;
    const IDM_TOGGLE: usize = 1002;
    const IDM_QUIT: usize = 1003;

    thread_local! {
        static TRAY_TX: std::cell::RefCell<Option<Sender<TrayEvent>>> = const { std::cell::RefCell::new(None) };
        static TRAY_ACTIVE: Cell<bool> = const { Cell::new(false) };
        static TASKBAR_CREATED_MSG: Cell<u32> = const { Cell::new(0) };
        static USE_GUID: Cell<bool> = const { Cell::new(true) };
    }

    TRAY_TX.with(|c| *c.borrow_mut() = Some(tx));

    fn copy_utf16_slice(dst: &mut [u16], text: &str) {
        dst.fill(0);
        let max_chars = dst.len().saturating_sub(1);
        for (i, u) in text.encode_utf16().take(max_chars).enumerate() {
            dst[i] = u;
        }
    }

    unsafe fn init_nid(hwnd: HWND, with_guid: bool) -> NOTIFYICONDATAW {
        // SAFETY: Zero-initialized `NOTIFYICONDATAW` with `cbSize` set.
        unsafe {
            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 1;
            if with_guid {
                nid.uFlags = NIF_GUID;
                nid.guidItem = ZENO_TRAY_GUID;
            }
            nid
        }
    }

    unsafe fn add_icon_clean(hwnd: HWND, active: bool) {
        // SAFETY: Removes any stale tray icon from a crashed/killed prior instance, then adds cleanly.
        unsafe {
            // Best-effort purge of orphaned GUID icon + (hwnd, uID) icon so duplicates never appear.
            let stale_guid = init_nid(hwnd, true);
            Shell_NotifyIconW(NIM_DELETE, &stale_guid);
            let stale_legacy = init_nid(hwnd, false);
            Shell_NotifyIconW(NIM_DELETE, &stale_legacy);

            let hinst = GetModuleHandleW(std::ptr::null());
            #[allow(clippy::manual_dangling_ptr)]
            let mut hicon = LoadIconW(hinst, 1usize as *const u16);
            if hicon.is_null() {
                hicon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            }

            let mut nid = init_nid(hwnd, true);
            nid.uFlags = NIF_GUID | NIF_MESSAGE | NIF_ICON | NIF_TIP;
            nid.uCallbackMessage = WM_TRAY_CALLBACK;
            nid.hIcon = hicon;
            copy_utf16_slice(
                &mut nid.szTip,
                if active {
                    "Zeno — Bypass is on"
                } else {
                    "Zeno — Off"
                },
            );

            if Shell_NotifyIconW(NIM_ADD, &nid) != 0 {
                USE_GUID.with(|c| c.set(true));
            } else {
                // Fallback without NIF_GUID (e.g. if exe moved between Portable & Installed paths).
                let mut fallback = init_nid(hwnd, false);
                fallback.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                fallback.uCallbackMessage = WM_TRAY_CALLBACK;
                fallback.hIcon = hicon;
                fallback.szTip = nid.szTip;
                Shell_NotifyIconW(NIM_ADD, &fallback);
                USE_GUID.with(|c| c.set(false));
            }
        }
    }

    unsafe fn modify_tooltip(hwnd: HWND, active: bool) {
        // SAFETY: Updates the existing tray icon tooltip without duplicating the icon.
        unsafe {
            let use_guid = USE_GUID.with(|c| c.get());
            let mut nid = init_nid(hwnd, use_guid);
            nid.uFlags |= NIF_TIP;
            copy_utf16_slice(
                &mut nid.szTip,
                if active {
                    "Zeno — Bypass is on"
                } else {
                    "Zeno — Off"
                },
            );
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    unsafe fn show_balloon(hwnd: HWND, title: &str, body: &str) {
        // SAFETY: Modifies the existing tray icon to show a non-intrusive Windows notification.
        unsafe {
            let use_guid = USE_GUID.with(|c| c.get());
            let mut nid = init_nid(hwnd, use_guid);
            nid.uFlags |= NIF_INFO;
            nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND;
            copy_utf16_slice(&mut nid.szInfoTitle, title);
            copy_utf16_slice(&mut nid.szInfo, body);
            Shell_NotifyIconW(NIM_MODIFY, &nid);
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
            // SAFETY: Re-registers tray icon cleanly when explorer.exe restarts without duplicating.
            unsafe { add_icon_clean(hwnd, active) };
            return 0;
        }

        match msg {
            WM_ZENO_UPDATE_STATE => {
                let active = wparam != 0;
                TRAY_ACTIVE.with(|c| c.set(active));
                // SAFETY: Updates existing tray icon tooltip.
                unsafe { modify_tooltip(hwnd, active) };
                0
            }
            WM_ZENO_SHOW_NOTICE => {
                if lparam != 0 {
                    // SAFETY: `lparam` is owned `Box<BalloonPayload>` from `TrayHandle::show_notice`.
                    let payload = unsafe { Box::from_raw(lparam as *mut BalloonPayload) };
                    // SAFETY: Shows tray notification on the icon thread.
                    unsafe { show_balloon(hwnd, &payload.title, &payload.body) };
                }
                0
            }
            WM_TRAY_CALLBACK => {
                let event = (lparam as u32) & 0xFFFF;
                if event == WM_LBUTTONUP {
                    TRAY_TX.with(|c| {
                        if let Some(ref tx) = *c.borrow() {
                            let _ = tx.send(TrayEvent::ToggleWindow);
                        }
                    });
                } else if event == NIN_BALLOONUSERCLICK {
                    TRAY_TX.with(|c| {
                        if let Some(ref tx) = *c.borrow() {
                            let _ = tx.send(TrayEvent::BalloonClicked);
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
                            PostMessageW(hwnd, WM_NULL, 0, 0);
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
                    let use_guid = USE_GUID.with(|c| c.get());
                    let nid = init_nid(hwnd, use_guid);
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    DestroyWindow(hwnd);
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

        if hwnd.is_null() {
            let _ = hwnd_tx.send(0);
            return;
        }

        // Add tray icon BEFORE notifying caller so icon exists before any window hide.
        add_icon_clean(hwnd, false);
        let _ = hwnd_tx.send(hwnd as usize);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
