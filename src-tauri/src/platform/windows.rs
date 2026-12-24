// src-tauri/src/platform/windows.rs
#![cfg(target_os = "windows")]

use std::{ffi::OsStr, os::windows::ffi::OsStrExt, sync::Mutex};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError},
    Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING},
    System::{
        Console::{AllocConsole, FreeConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle},
        Registry::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ, RegCloseKey, RegOpenKeyExW,
            RegQueryValueExW,
        },
        Threading::CreateMutexW,
    },
};

static SINGLE_INSTANCE_MUTEX: Mutex<Option<usize>> = Mutex::new(None);

unsafe extern "system" {
    fn MessageBoxW(h: *mut std::ffi::c_void, text: *const u16, cap: *const u16, ty: u32) -> i32;
    fn SetUnhandledExceptionFilter(
        h: Option<unsafe extern "system" fn(*mut std::ffi::c_void) -> i32>,
    ) -> Option<unsafe extern "system" fn(*mut std::ffi::c_void) -> i32>;
    fn GetCurrentThreadId() -> u32;
    fn GetModuleHandleExW(dw_flags: u32, lp_module_name: *const u16, ph_module: *mut *mut std::ffi::c_void) -> i32;
    fn GetModuleFileNameW(h_module: *mut std::ffi::c_void, lp_filename: *mut u16, n_size: u32) -> u32;
}

const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;

#[repr(C)]
struct ExceptionRecord {
    exception_code: u32,
    exception_flags: u32,
    exception_record: *const ExceptionRecord,
    exception_address: *const std::ffi::c_void,
    number_parameters: u32,
    exception_information: [usize; 15],
}

#[repr(C)]
struct ExceptionPointers {
    exception_record: *const ExceptionRecord,
    context_record: *const std::ffi::c_void,
}

unsafe extern "C" {
    fn freopen(path: *const u8, mode: *const u8, stream: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    fn __acrt_iob_func(index: u32) -> *mut std::ffi::c_void;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain([0]).collect()
}

pub fn detach_console() {
    unsafe {
        FreeConsole();
    }
}

pub fn show_fatal_dialog(title: &str, body: &str) {
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(body).as_ptr(),
            wide(title).as_ptr(),
            0x10, // MB_ICONERROR
        );
    }
}

pub fn ask_yes_no(title: &str, message: &str) -> bool {
    let result = unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            wide(message).as_ptr(),
            wide(title).as_ptr(),
            0x34, // MB_YESNO | MB_ICONWARNING
        )
    };
    result == 6 // IDYES
}

pub fn check_single_instance() -> bool {
    let mutex_name: Vec<u16> = wide("Local\\WuwaModFixerSingleInstanceMutex");

    unsafe {
        let handle = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
        if handle.is_null() {
            return true;
        }
        let err = GetLastError();
        if err == ERROR_ALREADY_EXISTS {
            return false;
        }
        if let Ok(mut guard) = SINGLE_INSTANCE_MUTEX.lock() {
            *guard = Some(handle as usize);
        }
    }
    true
}

pub fn cleanup_single_instance() {
    if let Ok(mut guard) = SINGLE_INSTANCE_MUTEX.lock() {
        if let Some(handle) = guard.take() {
            unsafe {
                CloseHandle(handle as *mut std::ffi::c_void);
            }
        }
    }
}

pub fn alloc_console_and_redirect() {
    unsafe {
        if AllocConsole() != 0 {
            freopen(b"CONIN$\0".as_ptr(), b"r\0".as_ptr(), __acrt_iob_func(0));
            freopen(b"CONOUT$\0".as_ptr(), b"w\0".as_ptr(), __acrt_iob_func(1));
            freopen(b"CONOUT$\0".as_ptr(), b"w\0".as_ptr(), __acrt_iob_func(2));

            let conout_name = wide("CONOUT$");
            let conin_name = wide("CONIN$");

            let generic_read_write = 0x80000000 | 0x40000000;
            let h_out = CreateFileW(
                conout_name.as_ptr(),
                generic_read_write,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            let h_in = CreateFileW(
                conin_name.as_ptr(),
                generic_read_write,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );

            SetStdHandle(STD_OUTPUT_HANDLE, h_out);
            SetStdHandle(STD_ERROR_HANDLE, h_out);
            SetStdHandle(STD_INPUT_HANDLE, h_in);
        }
    }
}

pub fn install_seh_handler(crash_callback: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32) {
    unsafe {
        SetUnhandledExceptionFilter(Some(crash_callback));
    }
}

fn seh_code_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR",
        0xC000_0025 => "EXCEPTION_NONCONTINUABLE_EXCEPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0xE06D_7363 => "MSVC_CPP_EXCEPTION",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        _ => "UNKNOWN_SEH_EXCEPTION",
    }
}

pub fn format_seh_exception(exception_info: *mut std::ffi::c_void) -> (u32, String) {
    let tid = unsafe { GetCurrentThreadId() };
    if exception_info.is_null() {
        return (0, format!("NATIVE CRASH (SEH)\nThreadId: {tid}\nExceptionInfo: null"));
    }

    let ptrs = unsafe { &*(exception_info as *const ExceptionPointers) };
    if ptrs.exception_record.is_null() {
        return (0, format!("NATIVE CRASH (SEH)\nThreadId: {tid}\nExceptionRecord: null"));
    }

    let rec = unsafe { &*ptrs.exception_record };
    let code = rec.exception_code;
    let addr = rec.exception_address as usize;
    let code_name = seh_code_name(code);

    let mut module_desc = String::from("<unknown>");
    if !rec.exception_address.is_null() {
        let mut hmod: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                rec.exception_address as *const u16,
                &mut hmod,
            )
        };
        if ok != 0 && !hmod.is_null() {
            let mut buf = [0u16; 512];
            let len = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) } as usize;
            let base = hmod as usize;
            let rva = addr.saturating_sub(base);
            if len > 0 && len <= buf.len() {
                let path_str = String::from_utf16_lossy(&buf[..len]);
                let short_name = std::path::Path::new(&path_str)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&path_str);
                module_desc = format!("{short_name}+0x{rva:X} (base=0x{base:X}, path={path_str})");
            } else {
                module_desc = format!("base=0x{base:X}+0x{rva:X}");
            }
        }
    }

    let mut out = format!(
        "NATIVE CRASH (SEH)\nExceptionCode: 0x{code:08X} ({code_name})\nExceptionFlags: 0x{:08X}\nExceptionAddress: 0x{addr:016X}\nModule: {module_desc}\nThreadId: {tid}",
        rec.exception_flags
    );

    if (code == 0xC000_0005 || code == 0xC000_0006) && rec.number_parameters >= 2 {
        let access_op = match rec.exception_information[0] {
            0 => "READ",
            1 => "WRITE",
            8 => "DEP_EXECUTE",
            other => {
                out.push_str(&format!(
                    "\nAccessOp: 0x{other:X}\nFaultAddress: 0x{:016X}",
                    rec.exception_information[1]
                ));
                return (code, out);
            }
        };
        out.push_str(&format!(
            "\nAccessViolation: {access_op} at 0x{:016X}",
            rec.exception_information[1]
        ));
    }

    (code, out)
}

pub fn is_webview2_installed() -> bool {
    let subkeys = [
        r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    ];

    let value_name = wide("pv");

    // Check HKEY_LOCAL_MACHINE
    for subkey in &subkeys {
        let wide_subkey = wide(subkey);
        let mut hkey = std::ptr::null_mut();
        let res = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if res == ERROR_SUCCESS {
            let mut val_type = 0;
            let mut cb_data = 0;
            let val_res = unsafe {
                RegQueryValueExW(
                    hkey,
                    value_name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    std::ptr::null_mut(),
                    &mut cb_data,
                )
            };
            unsafe { RegCloseKey(hkey) };
            if val_res == ERROR_SUCCESS && cb_data > 0 {
                return true;
            }
        }
    }

    // Check HKEY_CURRENT_USER
    let cu_subkey = r"Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    let wide_subkey = wide(cu_subkey);
    let mut hkey = std::ptr::null_mut();
    let res = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if res == ERROR_SUCCESS {
        let mut val_type = 0;
        let mut cb_data = 0;
        let val_res = unsafe {
            RegQueryValueExW(
                hkey,
                value_name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut cb_data,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if val_res == ERROR_SUCCESS && cb_data > 0 {
            return true;
        }
    }

    false
}

/// Automatically detects Windows System Proxy settings from Windows Registry.
pub fn get_system_proxy_url() -> Option<String> {
    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey = std::ptr::null_mut();

    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) == ERROR_SUCCESS {
            let mut proxy_enable: u32 = 0;
            let mut dword_size: u32 = std::mem::size_of::<u32>() as u32;
            let mut val_type = REG_DWORD;
            let enable_name = wide("ProxyEnable");

            let status = RegQueryValueExW(
                hkey,
                enable_name.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                &mut proxy_enable as *mut u32 as *mut u8,
                &mut dword_size,
            );

            if status == ERROR_SUCCESS && proxy_enable == 1 {
                let mut str_size: u32 = 0;
                let server_name = wide("ProxyServer");

                if RegQueryValueExW(
                    hkey,
                    server_name.as_ptr(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut str_size,
                ) == ERROR_SUCCESS
                    && str_size > 0
                {
                    let mut buffer: Vec<u8> = vec![0; str_size as usize];
                    let mut str_type = REG_SZ;
                    if RegQueryValueExW(
                        hkey,
                        server_name.as_ptr(),
                        std::ptr::null_mut(),
                        &mut str_type,
                        buffer.as_mut_ptr(),
                        &mut str_size,
                    ) == ERROR_SUCCESS
                    {
                        RegCloseKey(hkey);
                        let u16_slice =
                            std::slice::from_raw_parts(buffer.as_ptr() as *const u16, (str_size as usize) / 2);
                        let proxy_str = String::from_utf16_lossy(u16_slice)
                            .trim_matches('\0')
                            .trim()
                            .to_string();

                        if !proxy_str.is_empty() {
                            let target = if proxy_str.contains('=') {
                                proxy_str
                                    .split(';')
                                    .find(|p| p.starts_with("http=") || p.starts_with("https="))
                                    .and_then(|p| p.split('=').nth(1))
                                    .unwrap_or(&proxy_str)
                            } else {
                                &proxy_str
                            };

                            let formatted = if !target.starts_with("http://") && !target.starts_with("socks5://") {
                                format!("http://{}", target)
                            } else {
                                target.to_string()
                            };
                            return Some(formatted);
                        }
                    }
                }
            }
            RegCloseKey(hkey);
        }
    }
    None
}
