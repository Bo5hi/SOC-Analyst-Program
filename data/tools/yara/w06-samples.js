SOC_TOOLS.registerData('yara', 'w06-samples', {
  title: 'Week 6: test the Gatecrash rule',
  brief: '<p>Wednesday 2027-02-17. The night shift wrote a YARA rule for the info-stealer from KST-LT-0226 (InvoiceViewer.exe). Files F1 to F6 are the lab\'s test set; B1 to B3 are benign Kestrel files that any rule you deploy must not hit. All samples are harmless synthetic byte arrays built to look like the real files to YARA: same headers, sizes and strings, no working code.</p>' +
    '<ol><li>Before you press <strong>Run rule</strong>, predict for each file which strings match and whether the condition passes. Then run it and compare. For every file that does not match, name the exact part of the condition that failed.</li>' +
    '<li>Open F6 and use the <strong>Strings</strong> tab: the mutex is there, so why did $mtx miss? Fix the modifier and run again.</li>' +
    '<li>F1 is the packed sample. Look at its Strings and Hex views. Write a second rule, in the same editor, that catches the packed form without matching B1 to B3 (hint: UPX section names and the header).</li>' +
    '<li>Rewrite $mtx as a hex string (UTF-16LE is each character followed by 00) and confirm it hits the same files.</li>' +
    '<li>Try a deliberate mistake, such as a misspelled modifier or a string you never use in the condition, and read the error.</li></ol>',
  rule: [
    'rule Gatecrash_Stealer',
    '{',
    '    meta:',
    '        author      = "Kestrel SOC night shift"',
    '        description = "Gatecrash info-stealer"',
    '        date        = "2027-02-17"',
    '    strings:',
    '        $c2   = "aHR0cHM6Ly90ZWxlbWV0cnktc3luYy50ZXN0L2dhdGUucGhw" ascii',
    '        $mtx  = "GCx-7731-mtx" wide',
    '        $p1   = "Login Data" ascii wide',
    '        $p2   = "logins.json" ascii wide',
    '        $sql  = "FROM logins" ascii',
    '    condition:',
    '        uint16(0) == 0x5A4D and filesize < 600KB and ($c2 or $mtx) and 2 of ($p1, $p2, $sql)',
    '}'
  ].join('\n'),
  files: [
    {
      name: 'F1 InvoiceViewer.ex_', desc: 'Packed sample collected from KST-LT-0226 (PE32, UPX 4.02). 188,416 bytes.', size: 188416, fill: 'random', seed: 1101,
      pe: { sections: ['UPX0', 'UPX1', '.rsrc'], timestamp: 1802056495 },
      parts: [
        { at: 992, ascii: '4.02\u0000UPX!' },
        { at: 1024, hex: '00 00 00 00 00 00 00 00' },
        { at: 186880, ascii: 'KERNEL32.DLL\u0000ADVAPI32.dll\u0000CRYPT32.dll\u0000WININET.dll\u0000SHELL32.dll\u0000LoadLibraryA\u0000GetProcAddress\u0000VirtualProtect\u0000VirtualAlloc\u0000VirtualFree\u0000ExitProcess\u0000RegCloseKey\u0000CryptUnprotectData\u0000InternetOpenW\u0000SHGetFolderPathW\u0000' },
        { at: 187600, wide: 'InvoiceViewer' },
        { at: 187640, wide: 'Invoice Viewer 2.1' }
      ]
    },
    {
      name: 'F2 InvoiceViewer_unpacked.ex_', desc: 'The same sample after upx -d. 412,672 bytes.', size: 412672, fill: 'code', seed: 1102,
      pe: { sections: ['.text', '.rdata', '.data', '.rsrc', '.reloc'], timestamp: 1802056495 },
      parts: [
        { at: 243712, ascii: 'CreateMutexW\u0000GetLastError\u0000IsDebuggerPresent\u0000CopyFileW\u0000DeleteFileW\u0000CreateToolhelp32Snapshot\u0000RegSetValueExW\u0000CryptUnprotectData\u0000CryptStringToBinaryA\u0000BCryptDecrypt\u0000InternetOpenW\u0000HttpSendRequestW\u0000' },
        { at: 246176, ascii: 'SELECT origin_url, username_value, password_value FROM logins\u0000' },
        { at: 246272, ascii: 'SELECT host_key, name, encrypted_value FROM cookies\u0000' },
        { at: 246336, ascii: 'os_crypt\u0000' },
        { at: 246352, ascii: 'encrypted_key\u0000' },
        { at: 246368, ascii: 'Login Data\u0000' },
        { at: 246384, ascii: 'logins.json\u0000' },
        { at: 246400, ascii: 'key4.db\u0000' },
        { at: 246416, ascii: 'wallet.dat\u0000' },
        { at: 246432, ascii: 'aHR0cHM6Ly90ZWxlbWV0cnktc3luYy50ZXN0L2dhdGUucGhw\u0000' },
        { at: 246496, ascii: 'Content-Disposition: form-data; name="file"; filename="%s.zip"\u0000' },
        { at: 246560, ascii: 'hwid=%s\u0000' },
        { at: 246576, ascii: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\u0000' },
        { at: 246704, ascii: 'C:\\Users\\builder\\source\\repos\\gc\\Release\\gc.pdb\u0000' },
        { at: 249856, wide: 'GCx-7731-mtx\u0000' },
        { at: 249888, wide: '\\Google\\Chrome\\User Data\\Local State\u0000' },
        { at: 249968, wide: '\\Google\\Chrome\\User Data\\Default\\Login Data\u0000' },
        { at: 250064, wide: '\\Microsoft\\Edge\\User Data\\Default\\Login Data\u0000' },
        { at: 250160, wide: '\\Mozilla\\Firefox\\Profiles\u0000' },
        { at: 250224, wide: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run\u0000' },
        { at: 250320, wide: 'SyncHelper\u0000' },
        { at: 250352, wide: '\\Microsoft\\SyncHelper\\syncsvc.exe\u0000' }
      ]
    },
    {
      name: 'F3 gatecrash_intel_report.pdf', desc: 'A vendor threat-intelligence report about the Gatecrash family. 98,304 bytes.', size: 98304, fill: 'text', seed: 1103,
      fillText: '4 0 obj\n<< /Type /Page /Parent 2 0 R /Resources 6 0 R /Contents 5 0 R >>\nendobj\n',
      parts: [
        { at: 0, ascii: '%PDF-1.7\n%\u00e2\u00e3\u00cf\u00d3\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n' },
        { at: 8192, ascii: 'BT /F1 11 Tf (Gatecrash is a commodity info-stealer sold as a service.) Tj ET\n' },
        { at: 8320, ascii: 'BT /F1 11 Tf (It copies the Chrome Login Data database and runs:) Tj ET\n' },
        { at: 8448, ascii: 'BT /F2 10 Tf (SELECT origin_url, username_value, password_value FROM logins) Tj ET\n' },
        { at: 8576, ascii: 'BT /F1 11 Tf (Its C2 address is stored Base64 encoded, for example:) Tj ET\n' },
        { at: 8704, ascii: 'BT /F2 10 Tf (aHR0cHM6Ly90ZWxlbWV0cnktc3luYy50ZXN0L2dhdGUucGhw) Tj ET\n' },
        { at: 98290, ascii: '\n%%EOF\n' }
      ]
    },
    {
      name: 'F4 gc_variant_b.ex_', desc: 'Variant B from an ISAC sharing feed (larger build with bundled resources). 718,848 bytes.', size: 718848, fill: 'code', seed: 1104,
      pe: { sections: ['.text', '.rdata', '.data', '.rsrc', '.reloc'], timestamp: 1801445695 },
      parts: [
        { at: 395264, ascii: 'Login Data\u0000' },
        { at: 395280, ascii: 'logins.json\u0000' },
        { at: 395296, ascii: 'Local State\u0000' },
        { at: 395312, ascii: 'encrypted_key\u0000' },
        { at: 397824, wide: 'GCx-7731-mtx\u0000' },
        { at: 397856, wide: 'SyncHelper\u0000' }
      ]
    },
    {
      name: 'F5 gc_variant_c.dl_', desc: 'Variant C, built as a DLL, from a sandbox feed. 360,448 bytes.', size: 360448, fill: 'code', seed: 1105,
      pe: { sections: ['.text', '.rdata', '.data', '.reloc'], dll: true, timestamp: 1801963295 },
      parts: [
        { at: 229888, ascii: 'SELECT origin_url, username_value, password_value FROM logins\u0000' },
        { at: 229968, ascii: 'key4.db\u0000' },
        { at: 229984, ascii: 'Start\u0000' },
        { at: 233728, wide: 'GCx-7731-mtx\u0000' },
        { at: 233760, wide: '\\Mozilla\\Firefox\\Profiles\u0000' },
        { at: 233824, wide: 'logins.json\u0000' }
      ]
    },
    {
      name: 'F6 gc_variant_d.ex_', desc: 'Variant D from a sandbox feed. 220,160 bytes.', size: 220160, fill: 'code', seed: 1106,
      pe: { sections: ['.text', '.rdata', '.data', '.rsrc'], timestamp: 1802136895 },
      parts: [
        { at: 131088, ascii: 'GCx-7731-mtx\u0000' },
        { at: 131136, ascii: 'Login Data\u0000' },
        { at: 131168, ascii: 'SELECT origin_url, username_value, password_value FROM logins\u0000' },
        { at: 131248, ascii: 'wallet.dat\u0000' }
      ]
    },
    {
      name: 'B1 kst-inventory.exe', desc: 'Kestrel IT inventory tool, signed by Kestrel Manufacturing Code Signing. Benign.', size: 98304, fill: 'code', seed: 1201,
      pe: { sections: ['.text', '.rdata', '.data', '.rsrc'], timestamp: 1796000000 },
      parts: [
        { at: 61440, ascii: 'kst-inventory --scan\u0000' },
        { at: 61472, ascii: 'SELECT Name, Version, Vendor FROM Win32_Product\u0000' },
        { at: 61536, ascii: 'Kestrel Manufacturing Code Signing\u0000' },
        { at: 63488, wide: 'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\u0000' },
        { at: 63600, wide: 'KST Inventory Agent\u0000' }
      ]
    },
    {
      name: 'B2 Q1_Price_List.csv', desc: 'Supplier price list from Coldwater Bearings. Benign.', size: 6144, fill: 'text', seed: 1202,
      fillText: 'KP-1042,Bearing assembly 40mm,18.40,USD\nKP-1043,Bearing assembly 55mm,22.75,USD\nKP-2210,Pump shaft seal kit,64.10,USD\n',
      parts: [{ at: 0, ascii: 'part_no,description,unit_price,currency\n' }, { at: 6100, ascii: '\nEND OF LIST\n' }]
    },
    {
      name: 'B3 browser-cleanup.ps1', desc: 'IT script that clears browser caches on shared kiosks. Benign.', size: 4096, fill: 'text', seed: 1203,
      fillText: '# ------------------------------------------------------------\n',
      parts: [
        { at: 0, ascii: '# Kestrel IT: clear browser caches on lobby kiosks (owner: jsmith)\n' },
        { at: 128, ascii: '$base = "$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\Default"\n' },
        { at: 256, ascii: 'Remove-Item "$base\\Cache\\*" -Recurse -Force -ErrorAction SilentlyContinue\n' },
        { at: 384, ascii: '# Never delete Login Data or Local State: users would lose saved sign-ins.\n' },
        { at: 512, ascii: 'Write-Output "Cache cleared on $env:COMPUTERNAME"\n' }
      ]
    }
  ]
});
