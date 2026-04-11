# Native SMB Virtual File System for Midnight Commander (macOS)

**Author:** Teja Sayila (Concordia University - M.Eng. Electrical and Computer Engineering)
**Course:** ENGR 6791

## Project Overview
This project implements a native SMB/Samba Virtual File System (VFS) driver for Midnight Commander (`mc`) on macOS. Instead of relying on the standard macOS kernel-level drive mounting, this custom C-based VFS subclass utilizes the `libsmbclient` library to communicate directly with remote servers.

## Key Engineering Features
* **Direct VFS Integration:** Bypasses macOS mounting for direct network API calls.
* **Secure Authentication:** Implements fallback `input_dialog` UI for secure runtime credentials, alongside headless `.smbcredentials` parsing.
* **Random File Access (`lseek`):** Optimized network I/O allowing random seeking within large remote files without downloading the entire payload.
* **Advanced Attribute Preservation:** Real-time translation of `utime` nanosecond timestamps and safe-dummy implementation for `chown` to prevent cross-platform permission corruption.

## Documentation
Please see the attached **Project_Report.pdf** in this repository for the full technical breakdown, architecture design, and testing validation.
