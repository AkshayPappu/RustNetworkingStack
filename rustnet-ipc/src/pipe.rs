//! Byte-mode named pipes.
//!
//! The daemon creates each instance with an ACL that lets a normal user talk
//! to an elevated process. Reads and writes use overlapped I/O so one thread
//! can wait for a frame while another thread sends one. [`PipeEnd`] is
//! shareable so a client can close the read handle from another thread and
//! unblock a reader.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, DUPLICATE_SAME_ACCESS, FALSE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, WaitForSingleObject, INFINITE};

use crate::proto::read_frame;

const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

pub struct PipeEnd {
    handle: AtomicIsize,
}

unsafe impl Send for PipeEnd {}
unsafe impl Sync for PipeEnd {}

impl PipeEnd {
    fn from_raw(handle: HANDLE) -> Self {
        Self {
            handle: AtomicIsize::new(handle as isize),
        }
    }

    fn raw(&self) -> io::Result<HANDLE> {
        let handle = self.handle.load(Ordering::SeqCst);
        if handle == 0 || handle == INVALID_HANDLE_VALUE as isize {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"))
        } else {
            Ok(handle as HANDLE)
        }
    }

    pub fn duplicate(&self) -> io::Result<Self> {
        let current = self.raw()?;
        let mut dup = INVALID_HANDLE_VALUE;
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                current,
                GetCurrentProcess(),
                &mut dup,
                0,
                FALSE,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self::from_raw(dup))
    }

    pub fn close(&self) {
        let prev = self.handle.swap(0, Ordering::SeqCst);
        if prev != 0 && prev != INVALID_HANDLE_VALUE as isize {
            let handle = prev as HANDLE;
            unsafe {
                CancelIoEx(handle, ptr::null_mut());
                CloseHandle(handle);
            }
        }
    }

    pub fn read_exact(&self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            let n = self.read_some(&mut buf[off..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "pipe closed"));
            }
            off += n;
        }
        Ok(())
    }

    pub fn write_all(&self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.write_some(buf)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "pipe closed"));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    pub fn read_frame(&self) -> io::Result<Vec<u8>> {
        read_frame(&mut Io(self))
    }

    fn read_some(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let handle = self.raw()?;
        let event = Event::new()?;
        let mut overlapped = overlapped(event.raw());
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr().cast(),
                buf.len().min(u32::MAX as usize) as u32,
                ptr::null_mut(),
                &mut overlapped,
            )
        };
        finish_io(handle, ok, &mut overlapped)
    }

    fn write_some(&self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let handle = self.raw()?;
        let event = Event::new()?;
        let mut overlapped = overlapped(event.raw());
        let ok = unsafe {
            WriteFile(
                handle,
                buf.as_ptr().cast(),
                buf.len().min(u32::MAX as usize) as u32,
                ptr::null_mut(),
                &mut overlapped,
            )
        };
        finish_io(handle, ok, &mut overlapped)
    }
}

struct Event(HANDLE);

impl Event {
    fn new() -> io::Result<Self> {
        let handle = unsafe { CreateEventW(ptr::null(), FALSE, FALSE, ptr::null()) };
        if handle.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

fn overlapped(event: HANDLE) -> OVERLAPPED {
    let mut overlapped = unsafe { std::mem::zeroed::<OVERLAPPED>() };
    overlapped.hEvent = event;
    overlapped
}

fn finish_io(handle: HANDLE, immediate: i32, overlapped: &mut OVERLAPPED) -> io::Result<usize> {
    if immediate == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_IO_PENDING {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        let waited = unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
        if waited != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut transferred = 0u32;
    let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, FALSE) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(transferred as usize)
    }
}

struct Io<'a>(&'a PipeEnd);

impl std::io::Read for Io<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_some(buf)
    }
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn accept(name: &str) -> io::Result<(PipeEnd, PipeEnd)> {
    let handle = create_instance(name)?;
    let event = Event::new()?;
    let mut overlapped = overlapped(event.raw());
    let connected = unsafe { ConnectNamedPipe(handle, &mut overlapped) };
    if connected == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            let waited = unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
            if waited != WAIT_OBJECT_0 {
                unsafe { CloseHandle(handle) };
                return Err(io::Error::last_os_error());
            }
            let mut transferred = 0u32;
            let ok = unsafe { GetOverlappedResult(handle, &mut overlapped, &mut transferred, FALSE) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_PIPE_CONNECTED {
                    unsafe { CloseHandle(handle) };
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
            }
        } else if err != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(handle) };
            return Err(io::Error::from_raw_os_error(err as i32));
        }
    }
    let reader = PipeEnd::from_raw(handle);
    let writer = reader.duplicate()?;
    Ok((reader, writer))
}

pub fn connect(name: &str) -> io::Result<(PipeEnd, PipeEnd)> {
    let wide = wide(name);
    for _ in 0..50 {
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
            ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            let mode = PIPE_READMODE_BYTE;
            unsafe { SetNamedPipeHandleState(handle, &mode, ptr::null(), ptr::null()) };
            let reader = PipeEnd::from_raw(handle);
            let writer = reader.duplicate()?;
            return Ok((reader, writer));
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_PIPE_BUSY {
            return Err(io::Error::from_raw_os_error(err as i32));
        }
        unsafe { WaitNamedPipeW(wide.as_ptr(), 200) };
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "named pipe stayed busy",
    ))
}

fn create_instance(name: &str) -> io::Result<HANDLE> {
    let wide = wide(name);
    let (sd, mut sa) = security();
    let sa_ptr = sa
        .as_mut()
        .map(|sa| sa as *mut SECURITY_ATTRIBUTES)
        .unwrap_or(ptr::null_mut());
    let handle = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            sa_ptr,
        )
    };
    if let Some(sd) = sd {
        unsafe { LocalFree(sd) };
    }
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(handle)
    }
}

fn security() -> (Option<windows_sys::Win32::Foundation::HLOCAL>, Option<SECURITY_ATTRIBUTES>) {
    // Built-in Users, Administrators, and SYSTEM may use the pipe.
    let sddl = wide("D:(A;;GA;;;BU)(A;;GA;;;BA)(A;;GA;;;SY)");
    let mut sd = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, ptr::null_mut())
    };
    if ok == 0 || sd.is_null() {
        return (None, None);
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };
    (Some(sd), Some(sa))
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(Some(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn pending_read_does_not_block_a_write() {
        let name = format!(r"\\.\pipe\rustnet-io-{}", std::process::id());
        let server_name = name.clone();
        let server = thread::spawn(move || {
            let (reader, writer) = accept(&server_name).expect("accept");
            let (got_tx, got_rx) = std::sync::mpsc::channel();
            let reader = thread::spawn(move || {
                let first = reader.read_frame().expect("server read");
                got_tx.send(first).unwrap();
                let _ = reader.read_frame();
            });
            let got = got_rx.recv_timeout(Duration::from_secs(3)).expect("request");
            writer.write_all(&frame(b"pong")).expect("server write");
            drop(writer);
            drop(reader);
            got
        });
        let (read, write) = wait_connect(&name);
        let client = thread::spawn(move || read.read_frame().expect("client read"));
        thread::sleep(Duration::from_millis(50));
        write.write_all(&frame(b"ping")).expect("client write");
        assert_eq!(client.join().unwrap(), b"pong");
        assert_eq!(server.join().unwrap(), b"ping");
    }

    fn wait_connect(name: &str) -> (PipeEnd, PipeEnd) {
        let mut last = None;
        for _ in 0..50 {
            match connect(name) {
                Ok(ends) => return ends,
                Err(err) => last = Some(err),
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("connect failed: {}", last.unwrap());
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut out = (payload.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(payload);
        out
    }
}
