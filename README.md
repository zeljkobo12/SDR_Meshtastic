# Meshtastic SDR transceiver

A software-defined radio **Meshtastic** node for the EU 868 MHz band (MediumFast preset), with a browser interface.
It receives and sends with a LibreSDR (or receives with an RTL-SDR) using GNU Radio, and talks to normal Meshtastic
nodes: channel chat, replies and reactions, private (public-key) messages, node info and position, traceroute in both
directions, node map, signal levels and more.

Author: **YU7TTY** (Novi Sad, Serbia). Developed with the help of Claude (Anthropic).

> **Status:** a hobby project that works on the author's setup (LibreSDR with Tezuka firmware, Windows, radioconda).
> Several parts are written from the Meshtastic protocol as the author understood it and were tested against a real
> Wio Tracker L1 and live mesh traffic, but not against every firmware version. Expect rough edges.

## Features

- **Receive and send** text on several channels at once (default key `AQ==`), channel tabs with unread flashing
- Replies, emoji reactions, private messages with public-key encryption, traceroute (and answers to traceroutes to you)
- **Phone-friendly page:** Chat / Nodes switch, compact message box, touch map with pinch zoom
- Node list with search, SNR per message and node, battery/telemetry, node map with real map tiles (or offline)
- Automatic node info and position beacon, airtime meter, chat history that survives restarts
- Headless RX/TX flowgraphs with live gain and frequency-shift settings, Windows launchers and autostart

## Requirements

- Windows (tested), [radioconda](https://github.com/ryanvolz/radioconda) with GNU Radio 3.10, `gr-lora_sdr` and `gr-iio` (for the LibreSDR)
- A LibreSDR / PlutoSDR-type radio (RX + TX), or an RTL-SDR for receiving only
- Python packages `pyzmq` and `cryptography` (included in radioconda)

## Quick start

1. Copy `mesh_config.example.json` to `mesh_config.json` and set your node name, position and channels
   (or just start once: a config with a random node number is created for you).
2. Edit the radio address in the `.grc` files and `.bat` files if yours is not `192.168.3.56`.
3. Run `start_all_libresdr.bat`, then open <http://127.0.0.1:8080>.
4. After updating files, restart the windows and press Ctrl+F5 in the browser.

Try the interface without a radio: `python mesh_web.py --demo`

## Settings

| File | Content | Notes |
|---|---|---|
| `rx_settings.json` | `{"gain": 40, "offset": 0}` | RX gain in dB. Keep RX offset at 0 |
| `tx_settings.json` | `{"atten": 40, "offset": 14000}` | TX attenuation (0 = maximum power) and frequency shift in Hz. The offset is specific to the author's LibreSDR crystal: measure your own, start with 0 |
| `mesh_config.json` | node name, channels, position, beacon | **private**, created on first start |

Both radio settings files are re-read every 2 seconds while running. With a power amplifier add a safety floor,
for example `"min_atten": 12`, so a typing mistake cannot overdrive it.

## Safety and legal

- **Transmitting requires a licence or must follow the rules of your country.** In the EU the 869.4-869.65 MHz band
  is usually limited to 500 mW ERP and 10 % duty cycle. You are responsible for what you transmit.
- Use a proper antenna or dummy load, and never connect an amplifier without checking its maximum input level.
- The web interface has **no login**. Anyone who can reach its port can transmit through your radio. Keep it on your
  LAN or VPN, never on the open internet.
- `mesh_config.json` contains your private key and position, and `mesh_state.json` your chat history. They are in
  `.gitignore`: do not publish them.
- Map tiles are loaded by your browser from Esri or OpenStreetMap, which tells them the area you are looking at.
  The offline view needs no internet.

## Credits

- **Josh Conway ("crankylinuxuser")** - the original GNU Radio Meshtastic flowgraphs
  ([Meshtastic_SDR](https://gitlab.com/crankylinuxuser/meshtastic_sdr)) that the flowgraphs here grew from.
- **gr-lora_sdr** by J. Tapparel, O. Afisiadis, P. Mayoraz, A. Balatsoukas-Stimming and A. Burg, EPFL (GPL-3.0),
  inspired by `gr-lora` by Pieter Robyns et al. If you use it in research please cite: *An Open-Source LoRa Physical
  Layer Prototype on GNU Radio*, IEEE SPAWC 2020. <https://github.com/tapparelj/gr-lora_sdr>
- **GNU Radio** and the **Meshtastic** project, whose protocol and open documentation made this possible.
- **pyzmq** and **cryptography** libraries; map tiles (c) Esri and OpenStreetMap contributors.
- **Claude** (Anthropic) wrote and debugged much of the Python code and the flowgraph edits together with the author.

## License

Copyright (C) 2026 YU7TTY

This program is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3 of the License,
or (at your option) any later version. It is distributed in the hope that it will be useful, but
**without any warranty**; see the `LICENSE` file.

Third-party components keep their own licences (gr-lora_sdr and GNU Radio: GPL-3.0).


# SDR_Meshtastic

## Screenshots

### GNU Radio Companion flowgraph

![GRC Flowgraph](images/EU_MediumFast_TX_LibreSDR_headless.png)
![GRC Flowgraph](images/Meshtastic_EU_MediumFast_RTL_local.png)
![GRC Flowgraph](images/Meshtastic_EU_MediumFast_LibreSDR_local.png)

### Web Preview

![Web Preview](images/Web_view.png)


### Mobile Web Preview

![Mobile Web Preview](images/Phone_Layout.jpg)

### sdrpp

![sdrpp](images/SDR_LORA.png)

### Architecture diagram

[![Architecture diagram](https://gitdiagram.com/diagram-badge.svg)](https://gitdiagram.com/zeljkobo12/sdr_meshtastic?utm_source=readme&utm_medium=badge)



