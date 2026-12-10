# PhoneDrop

Move photos, videos, files and text between an iPhone and any Windows, Linux or Mac computer.
On the iPhone it's a home-screen app that runs in Safari, so there's nothing to install from the App Store.
On the computer it's one Python file. Nothing goes through the cloud.

## 1. Start it on the computer

You need Python 3.8 or newer.

- **Windows:** double-click `PhoneDrop.bat`. If you don't have Python, get it from python.org and tick "Add to PATH" while installing.
- **Linux or Mac:** run `./phonedrop.sh`, or `python3 phonedrop.py`.

A PhoneDrop window opens in the computer's browser. It shows a **pairing code** and the addresses the iPhone can use.

The first time on Windows, the firewall asks about Python. Click **Allow** for private networks.

## 2. Connect the iPhone (one time)

1. In Safari, open the address shown on the computer. `http://phonedrop.local:8765` is best because it keeps working even when the computer's network address changes.
2. Enter the pairing code.
3. Tap Share, then **Add to Home Screen**.

From then on, open PhoneDrop from the home screen like any other app.

## How it connects

| Connection | What to do | Speed |
|---|---|---|
| Same Wi-Fi | Nothing | Fast |
| iPhone hotspot over Wi-Fi | iPhone: Settings → Personal Hotspot → turn on "Allow Others to Join". Then join that network on the computer. | Fast |
| iPhone hotspot over **Bluetooth** | Pair the computer with the iPhone, then join its network. On Windows: Bluetooth icon in the taskbar → "Join a Personal Area Network". On Linux: Bluetooth settings → the iPhone → Network. | Slow (good for photos and text) |
| iPhone hotspot over USB | Plug in the cable and tap **Trust** on the iPhone. Windows needs Apple's "Apple Devices" or iTunes app installed for the driver. | Fast |

The computer notices a new connection within a few seconds, and the iPhone app finds the computer on its own.

**Why Bluetooth only works through the hotspot:** Apple doesn't let iPhone apps or Safari send files over Bluetooth to Windows or Linux. Bluetooth hotspot is the one way iOS lets them talk over Bluetooth, so PhoneDrop uses it. You may need a cellular plan that includes Personal Hotspot. Transfers between the phone and computer stay local, but the computer may also use your mobile data for its own internet traffic while it's connected.

## What keeps the connection reliable

- **Interrupted transfers resume where they stopped.** Files go in pieces. If the connection drops, you leave the app, or the computer restarts, the transfer carries on from the last piece once the connection is back. You never start over.
- **The app finds the computer again on its own.** It tries the last address, the `.local` name, every address the computer has had, the iPhone's hotspot network, and finally scans the local network.
- **Live updates.** New files and text show up on the other device within about a second.
- **Transfer size adapts.** Pieces are large on fast Wi-Fi and small on slow Bluetooth.
- **Files keep their original date**, and nothing is ever overwritten. A second `IMG_1234.jpg` is saved as `IMG_1234 (1).jpg`.

## Options

```
python3 phonedrop.py [-d FOLDER] [-p PORT] [--name NAME] [--code CODE] [--new-code] [--no-browser] [--no-mdns]
```

Folder, port, name and code are remembered in `~/.phonedrop/config.json`. `--new-code` makes a new code and unpairs every phone.

## Tips and limits

- **Saving to Photos:** open a photo in Files and touch and hold it. For a video, tap Download, then in the Files app choose Save Video.
- **HEIC or JPG:** by default iOS converts HEIC photos to JPG when you send them. To keep the originals, go to Settings → Photos → Transfer to Mac or PC → Keep Originals.
- **Keep PhoneDrop open during big transfers.** iOS pauses web apps in the background. When you come back, the transfer resumes on its own.
- **Security:** a device needs the pairing code to connect, and after 10 wrong tries it's blocked for a minute. Traffic isn't encrypted (plain HTTP), so use it on your own Wi-Fi or the iPhone's hotspot rather than public Wi-Fi.
- **If `phonedrop.local` doesn't open**, use the number address instead (for example `http://192.168.1.20:8765`). Some networks block name lookups like this.
