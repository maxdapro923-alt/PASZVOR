**PASZVOR**

**Offline desktop password generator, strength checker, and encrypted vault for *Windows***.

**What It Does?**

>• **Master Passkey**: Creates a salted SHA-256 hash (master.key) on first launch so your passkey is never stored in plain text.

>• **20-Minute Auto-Lock**: Locks the vault and clears memory after 20 minutes of no mouse or keyboard input.

>• **Password Generator**: Generates random passwords (8–64 chars) using BCryptGenRandom with one-click copy and 30-second clipboard auto-clear.

>• **Strength Checker**: Rates passwords (Weak, Moderate, Strong, Very Strong) as you type.

>• **Encrypted Storage**: Saves account labels and passwords in vault.dat using Windows CNG AES-256-CBC.

**Portable & *Source* Versions**

>• **Portable**: Download PASZVOR-Portable.zip from Releases, extract PASZVOR.exe into its own folder, and run it. It creates master.key and vault.dat in that same folder. No installer or registry edits.
>• **Source**: Download the source ZIP or clone this repo to read the C code and build PASZVOR.exe yourself.

**IMPORTANT. SAFETY Notice (Not Malware!!)**

>**PASZVOR.exe** is safe and **NOT a malware.** Because it is an unsigned *C executable built with MinGW GCC (without a paid code-signing certificate)*, Windows Defender SmartScreen or your browser may show an *"Unknown Publisher" warning.*

>• **No network code**: Does not link ws2_32.dll or wininet.dll—it cannot connect to the internet.

>• **Native Windows crypto**: Uses Microsoft's bcrypt.dll (BCryptGenRandom, BCryptEncrypt, BCryptDecrypt).

>• **Full source included**: Every line is in main.c, crypto.c, crypto.h, and resource.rc.

**Build From Source (MinGW GCC)**

```bash
windres resource.rc -O coff -o resource.res
gcc -O2 -Wall -Wextra -static -mwindows main.c crypto.c resource.res -o PASZVOR.exe -lbcrypt -lcomctl32 -lgdi32 -luser32
```

**License**

****MIT License — Copyright (c) 2023–2026 Bedashray Dutta. See LICENSE.****