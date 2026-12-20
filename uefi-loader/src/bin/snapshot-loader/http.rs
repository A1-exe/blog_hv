//! Downloads over HTTP through the firmware's own network stack.

use core::{ffi::c_void, fmt::Write, ptr};

use r_efi::{
    efi::{self, Event, Guid, Handle, Status},
    protocols::service_binding,
};

use crate::{Firmware, Line};

// The r-efi crate lacks the protocols below. Their layout comes from the UEFI
// specification, chapters 28 (IPv4) and 29 (HTTP).

const HTTP_BINDING_GUID: Guid =
    Guid::from_fields(0xBDC8E6AF, 0xD9BC, 0x4379, 0xA7, 0x2A, &[0xE0, 0xC4, 0xE7, 0x5D, 0xAE, 0x1C]);
const HTTP_GUID: Guid =
    Guid::from_fields(0x7A59B29B, 0x910B, 0x4171, 0x82, 0x42, &[0xA8, 0x5A, 0x0D, 0xF2, 0x5B, 0x5B]);
const IP4_CONFIG2_GUID: Guid =
    Guid::from_fields(0x5B446ED1, 0xE30B, 0x4FAA, 0x87, 0x1A, &[0x36, 0x54, 0xEC, 0xA3, 0x60, 0x80]);

#[repr(C)]
struct Ip4Config2 {
    set_data: extern "efiapi" fn(*mut Ip4Config2, u32, usize, *const c_void) -> Status,
    get_data: extern "efiapi" fn(*mut Ip4Config2, u32, *mut usize, *mut c_void) -> Status,
    _register: usize,
    _unregister: usize,
}

const INTERFACE_INFO: u32 = 0;
const POLICY: u32 = 1;
const POLICY_DHCP: u32 = 1;
/// Offset of the station's address in `EFI_IP4_CONFIG2_INTERFACE_INFO`.
const STATION_ADDRESS: usize = 104;

#[repr(C)]
struct AccessPoint {
    use_default_address: efi::Boolean,
    address: [u8; 4],
    subnet: [u8; 4],
    port: u16,
}

#[repr(C)]
struct HttpConfig {
    /// 1 means HTTP/1.1.
    version: u32,
    timeout_ms: u32,
    is_ipv6: efi::Boolean,
    access_point: *const AccessPoint,
}

#[repr(C)]
struct Header {
    name: *const u8,
    value: *const u8,
}

#[repr(C)]
struct Request {
    /// 0 means GET.
    method: u32,
    url: *const u16,
}

/// Values of `EFI_HTTP_STATUS_CODE`.
const HTTP_200: u32 = 3;
const HTTP_206: u32 = 9;

#[repr(C)]
struct Message {
    /// Points to a `Request`, to the status code of a response, or nowhere.
    data: *mut c_void,
    header_count: usize,
    headers: *mut Header,
    body_len: usize,
    body: *mut c_void,
}

#[repr(C)]
struct Token {
    event: Event,
    status: Status,
    message: *mut Message,
}

#[repr(C)]
struct Http {
    _get_mode_data: usize,
    configure: extern "efiapi" fn(*mut Http, *const HttpConfig) -> Status,
    request: extern "efiapi" fn(*mut Http, *mut Token) -> Status,
    cancel: extern "efiapi" fn(*mut Http, *mut Token) -> Status,
    response: extern "efiapi" fn(*mut Http, *mut Token) -> Status,
    poll: extern "efiapi" fn(*mut Http) -> Status,
}

/// Longest wait for the server, in units of 100 ns.
const TIMEOUT: u64 = 10 * 10_000_000;
const ATTEMPTS: u32 = 10;

/// A web server that a network card can reach.
pub struct Server<'a> {
    fw: &'a Firmware,
    http: *mut Http,
    /// Host name or address, with an optional port.
    host: &'a str,
    /// Address that the network gave to this computer.
    pub own_address: [u8; 4],
    done: Event,
    timer: Event,
}

impl<'a> Server<'a> {
    /// Get an address with DHCP on the card that started this program, or on any other.
    pub fn connect(fw: &'a Firmware, boot_device: Handle, host: &'a str) -> Result<Self, &'static str> {
        let cards = fw.handles(&HTTP_BINDING_GUID);
        if cards.is_empty() {
            return Err("the firmware has no HTTP support for its network cards");
        }
        let boot_path = fw.path(boot_device);
        let is_boot_card = |&&card: &&Handle| {
            let path = fw.path(card);
            !path.is_empty() && boot_path.starts_with(path)
        };
        let first = cards.iter().find(is_boot_card);
        for &card in first.into_iter().chain(cards) {
            if let Some(server) = Self::open(fw, card, host) {
                return Ok(server);
            }
        }
        Err("no network card got an address from a DHCP server")
    }

    fn open(fw: &'a Firmware, card: Handle, host: &'a str) -> Option<Self> {
        let own_address = request_address(fw, card)?;
        let binding = fw.protocol::<service_binding::Protocol>(card, &HTTP_BINDING_GUID)?;
        let (mut child, mut done, mut timer) = (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        unsafe {
            if ((*binding).create_child)(binding, &mut child) != Status::SUCCESS {
                return None;
            }
            for (kind, event) in [(0, &mut done), (efi::EVT_TIMER, &mut timer)] {
                let status =
                    ((*fw.bs).create_event)(kind, efi::TPL_CALLBACK, None, ptr::null_mut(), event);
                if status != Status::SUCCESS {
                    return None;
                }
            }
        }
        let http = fw.protocol::<Http>(child, &HTTP_GUID)?;
        let server = Self { fw, http, host, own_address, done, timer };
        server.reset().ok()?;
        Some(server)
    }

    /// Drop the connection, if one exists, and prepare a new one.
    fn reset(&self) -> Result<(), &'static str> {
        let access_point = AccessPoint {
            use_default_address: efi::Boolean::TRUE,
            address: [0; 4],
            subnet: [0; 4],
            port: 0,
        };
        let config = HttpConfig {
            version: 1,
            timeout_ms: 10_000,
            is_ipv6: efi::Boolean::FALSE,
            access_point: &access_point,
        };
        let status = unsafe {
            ((*self.http).configure)(self.http, ptr::null());
            ((*self.http).configure)(self.http, &config)
        };
        if status == Status::SUCCESS { Ok(()) } else { Err("the firmware refused an HTTP connection") }
    }

    /// Start one operation and wait until it ends.
    fn run(
        &self,
        start: extern "efiapi" fn(*mut Http, *mut Token) -> Status,
        message: &mut Message,
    ) -> Result<(), &'static str> {
        const FAILED: &str = "the web server did not answer";
        let bs = self.fw.bs;
        let mut token = Token { event: self.done, status: Status::NOT_READY, message };
        unsafe {
            ((*bs).check_event)(self.done); // clears a signal that came too late
            ((*bs).set_timer)(self.timer, efi::TIMER_RELATIVE, TIMEOUT);
            if start(self.http, &mut token) != Status::SUCCESS {
                return Err(FAILED);
            }
            while ((*bs).check_event)(self.done) != Status::SUCCESS {
                if ((*bs).check_event)(self.timer) == Status::SUCCESS {
                    ((*self.http).cancel)(self.http, &mut token);
                    return Err(FAILED);
                }
                ((*self.http).poll)(self.http);
            }
        }
        // The firmware wrote the status while this function only lent it the token.
        let status = unsafe { ptr::addr_of!(token.status).read_volatile() };
        if status == Status::SUCCESS { Ok(()) } else { Err(FAILED) }
    }

    /// Read exactly `len` bytes of a file from `offset` on.
    pub fn fetch(&self, file: &str, offset: u64, dst: u64, len: u64) -> Result<(), &'static str> {
        match self.read(file, offset, dst, len)? {
            n if n == len => Ok(()),
            _ => Err("the web server sent too little"),
        }
    }

    /// Read up to `len` bytes of a file from `offset` on. Returns how many arrived.
    /// A lost connection costs only one attempt.
    pub fn read(&self, file: &str, offset: u64, dst: u64, len: u64) -> Result<u64, &'static str> {
        let mut result = Err("");
        for _ in 0..ATTEMPTS {
            result = self.try_read(file, offset, dst, len);
            if result.is_ok() {
                break;
            }
            unsafe { ((*self.fw.bs).stall)(500_000) };
            self.reset()?;
        }
        result
    }

    fn try_read(&self, file: &str, offset: u64, dst: u64, len: u64) -> Result<u64, &'static str> {
        let (mut url, mut host, mut range) = (Line::new(), Line::new(), Line::new());
        let written = write!(url, "http://{}/{file}\0", self.host)
            .and(write!(host, "{}\0", self.host))
            .and(write!(range, "bytes={offset}-{}\0", offset + len - 1));
        written.map_err(|_| "the server's address is too long")?;
        let mut wide = [0u16; Line::SIZE];
        for (wide, byte) in wide.iter_mut().zip(url.bytes()) {
            *wide = *byte as u16;
        }
        let mut headers = [
            Header { name: c"Host".as_ptr().cast(), value: host.bytes().as_ptr() },
            Header { name: c"Range".as_ptr().cast(), value: range.bytes().as_ptr() },
        ];
        let mut request = Request { method: 0, url: wide.as_ptr() };
        let mut message = Message {
            data: (&raw mut request).cast(),
            header_count: headers.len(),
            headers: headers.as_mut_ptr(),
            body_len: 0,
            body: ptr::null_mut(),
        };
        self.run(unsafe { (*self.http).request }, &mut message)?;

        let mut code = 0u32;
        let mut done = 0;
        let mut expected = len;
        while done < expected {
            let first = done == 0 && code == 0;
            let mut message = Message {
                data: if first { (&raw mut code).cast() } else { ptr::null_mut() },
                header_count: 0,
                headers: ptr::null_mut(),
                body_len: (expected - done) as usize,
                body: (dst + done) as *mut c_void,
            };
            self.run(unsafe { (*self.http).response }, &mut message)?;
            if first {
                code = unsafe { (&raw const code).read_volatile() };
                let length = content_length(&message);
                if !message.headers.is_null() {
                    unsafe { ((*self.fw.bs).free_pool)(message.headers.cast()) };
                }
                // A server may ignore the range and send the whole file.
                if code != HTTP_206 && !(code == HTTP_200 && offset == 0) {
                    return Err("the web server refused a file");
                }
                expected = expected.min(length.ok_or("the web server named no length")?);
            }
            if message.body_len == 0 && done < expected {
                return Err("the web server sent too little");
            }
            done += message.body_len as u64;
        }
        Ok(done)
    }
}

/// Find the `Content-Length` header of a response.
fn content_length(message: &Message) -> Option<u64> {
    if message.headers.is_null() {
        return None;
    }
    let text = |start: *const u8| unsafe { core::ffi::CStr::from_ptr(start.cast()) }.to_str().ok();
    // SAFETY: the firmware allocated this many headers with strings that end at a zero.
    let headers = unsafe { core::slice::from_raw_parts(message.headers, message.header_count) };
    let header = headers
        .iter()
        .find(|h| text(h.name).is_some_and(|name| name.eq_ignore_ascii_case("Content-Length")))?;
    text(header.value)?.trim().parse().ok()
}

/// Ask a DHCP server for an address and wait for it.
fn request_address(fw: &Firmware, card: Handle) -> Option<[u8; 4]> {
    let config = fw.protocol::<Ip4Config2>(card, &IP4_CONFIG2_GUID)?;
    unsafe {
        let policy = POLICY_DHCP;
        ((*config).set_data)(config, POLICY, size_of::<u32>(), (&raw const policy).cast());
        for _ in 0..200 {
            let mut info = [0u64; 64];
            let mut size = size_of_val(&info);
            let status =
                ((*config).get_data)(config, INTERFACE_INFO, &mut size, info.as_mut_ptr().cast());
            let address = (info.as_ptr().cast::<u8>()).add(STATION_ADDRESS).cast::<[u8; 4]>().read();
            if status == Status::SUCCESS && address != [0; 4] {
                return Some(address);
            }
            ((*fw.bs).stall)(100_000);
        }
    }
    None
}
