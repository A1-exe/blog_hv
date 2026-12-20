//! Out-of-band COM1 (`0x3F8`) serial logging for the UEFI hypervisor loader
//! and `#VMEXIT` handlers.
//!
//! Uses direct port I/O without heap allocations or UEFI Boot Services so logs
//! remain available both before and after `ExitBootServices` (with `GIF = 0`).

use core::fmt::{self, Write};
use spin::Mutex;
use x86_64::instructions::{interrupts::without_interrupts, port::Port};

const COM1_BASE: u16 = 0x3F8;
static SERIAL_LOCK: Mutex<()> = Mutex::new(());

/// Initialize COM1 (115200 baud, 8N1, FIFO enabled, interrupts disabled).
pub fn init() {
    unsafe {
        Port::<u8>::new(COM1_BASE + 1).write(0x00); // Disable interrupts
        Port::<u8>::new(COM1_BASE + 3).write(0x80); // Enable DLAB
        Port::<u8>::new(COM1_BASE + 0).write(0x01); // 115200 baud (divisor = 1)
        Port::<u8>::new(COM1_BASE + 1).write(0x00);
        Port::<u8>::new(COM1_BASE + 3).write(0x03); // 8 bits, no parity, 1 stop
        Port::<u8>::new(COM1_BASE + 2).write(0xC7); // Enable + clear FIFO
        Port::<u8>::new(COM1_BASE + 4).write(0x0B); // RTS/DSR set
    }
}

/// Write a single byte to COM1, converting `\n` to `\r\n`.
pub fn write_byte(byte: u8) {
    if byte == b'\n' {
        write_raw_byte(b'\r');
    }
    write_raw_byte(byte);
}

/// Write a raw byte directly to COM1 once the transmit holding register is empty.
#[inline]
pub fn write_raw_byte(byte: u8) {
    unsafe {
        let mut lsr = Port::<u8>::new(COM1_BASE + 5);
        let mut data = Port::<u8>::new(COM1_BASE);
        // Bounded spin so missing UART hardware on bare metal cannot hang forever.
        for _ in 0..100_000 {
            if (lsr.read() & 0x20) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        data.write(byte);
    }
}

pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            write_byte(b);
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    // The loader prints from inside the guest, and the `#VMEXIT` handlers print from
    // the host. An interrupt that exits to the host while the guest holds the lock
    // would leave the host waiting for it on the same core forever.
    without_interrupts(|| {
        let _guard = SERIAL_LOCK.lock();
        let _ = SerialWriter.write_fmt(args);
    });
}

#[macro_export]
macro_rules! hv_print {
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! hv_println {
    () => {
        $crate::serial::_print(core::format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::serial::_print(core::format_args!("{}\n", core::format_args!($($arg)*)))
    };
}
