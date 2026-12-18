# keybusdev.ko

A Linux Kernel Module for interacting with the DSC keybus protocol using GPIO
on Linux.

## Features

* exposes a /dev/keybus device for reading all the packets arriving from the
  alarm system
* exposes a kernel object under /sys/keybus for reading the latest state of the
  alarm system and statistics

Currently validated:
- Raspberry Pi 3 Model B Rev 1.2 running Debian GNU/Linux 13.8 (trixie) with
  Linux `6.18.65+rpt-rpi-v8` (`aarch64`). The module was built, loaded and
  unloaded, and live keybus packet activity was observed.

Build-tested against Linux `6.12.47+rpt-rpi-v8` headers on the Debian 13.8
system above; runtime testing was performed on `6.18.65+rpt-rpi-v8`.

Historical tests (not revalidated on this branch):
- Raspberry Pi B (Rev 2.1 UK) using `Linux raspberrypi 4.1.13+ #826 PREEMPT 
Fri Nov 13 20:13:22 GMT 2015 armv6l GNU/Linux`.
- Raspberry Pi 3 Model B Rev 1.2 (Pi 3 B+) using `Linux retropie 4.14.98-v7+ #1200 SMP 
Tue Feb 12 20:27:48 GMT 2019 armv7l GNU/Linux`.

## Installation

Connect keybus DATA to GPIO 23 and keybus CLK to GPIO 24. Remember
that keybus is 12V where as Raspberry PI can only cope with 3.3V. You
need some shield in between. For example, the shield shown below is based 
on configuring the GPIO ports as pull up and then pulling them down to GRDN 
when keybus is high.

![shield.png](shield.png)

### Configure the pins

The module requests GPIO 23/24 as inputs and enables their internal pull-ups
while loaded; the pull-ups are cleared when it is unloaded. The legacy
`keybusdev-overlay.dts` overlay is not required for this setup.

### Compile, install, and load the kernel module

The module must be built against headers matching the running kernel. On Debian,
install `build-essential` and the kernel-header package matching `uname -r`.
Confirm `/lib/modules/$(uname -r)/build` exists before building.

```
make
sudo make modules_install
sudo depmod -a
sudo modprobe keybusdev
```

To load the installed module automatically at boot, add it to
`/etc/modules-load.d/keybusdev.conf`:

```
echo keybusdev | sudo tee /etc/modules-load.d/keybusdev.conf
```

The `systemd-modules-load` service reads this configuration during boot.

You can use the module parameters `active_low` (default is 0), `gpio_data`
(default 23) and `gpio_clk` (default 24) to specify your configuration.
The GPIO parameters are line offsets on the `pinctrl-bcm2835` GPIO chip, not
Linux global GPIO numbers.

## The /sys/keybus/ directory

You can use the files under `/sys/keybus` to retrieve statistics and the latest
keybus device status.

For example:

```
cat /sys/keybus/keybus/keybus_status
```

## The /dev/keybus device

The device will internally buffer up to 128 events. If there are more
events coming in before old events are read by user code, then older
events are overwritten.

To read an event, open the `/dev/keybus` device an read. To read the
next event, seek to the beginning of the file and read again. Reading
from offset 0 will block until there is a new event.

You can also use `cat` to retrieve the events.

```
while cat /dev/keybus; do sleep 1; done
```

### Interpreted output

Each event contains the packet's raw bits, followed by `|` and the decoded
text. For example:

```
<raw packet bits> | 27 [STATUS 1]: Ready, Sensor4
```

The module decodes:

* `05 [STATUS]`: system flags such as Backlight, Fire, Armed, and Ready.
* `27 [STATUS 1]`, `2D [STATUS 2]`, `34 [STATUS 3]`, and `3E [STATUS 4]`:
  system flags and active sensor bits for `Sensor1`–`Sensor32`.
* `A5 [TIMESTAMP]`: timestamps and recognized events such as arming or
  disarming.

Other packets are labeled with a known command name or `UNKNOWN`. Packets with
a CRC error are reported as `CRC ERROR`. Sensor names are generic protocol
labels; map them to installed zone names in user-space software.
