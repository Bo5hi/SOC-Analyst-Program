SOC_TOOLS.registerData('yara', 'tutorial-yara', {
  title: 'Tutorial: your first YARA rules',
  brief: '<p>A YARA rule has a name, optional <code>meta:</code>, the <code>strings:</code> to look for, and a <code>condition:</code> that decides whether the file matches. Five small harmless files are loaded. Work through these steps, pressing <strong>Run rule</strong> (or Ctrl+Enter) after each change.</p>' +
    '<ol><li>Run the starter rule. Which file matches, and which strings hit? Click a file name, then an offset in the Matches tab to see the bytes in the Hex view.</li>' +
    '<li>Add a second rule below the first: <code>rule Is_PE { condition: uint16(0) == 0x5A4D }</code>. uint16 reads two bytes little-endian, so the bytes 4D 5A ("MZ") read as 0x5A4D.</li>' +
    '<li>Add <code>$hello = "Hello from Kestrel"</code> to a rule and use it. Run it, then add the <code>wide</code> modifier, then <code>ascii wide</code>. Watch the match count on hello.exe change.</li>' +
    '<li>Write a rule with <code>$inv = "invoice" nocase</code> and <code>#inv &gt;= 2</code>. Then try <code>fullword</code>.</li>' +
    '<li>Write a hex string with a jump: <code>$pe = { 4D 5A [60-200] 50 45 00 00 }</code> (MZ, up to 200 bytes of anything, then "PE" and two zero bytes). Which files match? Add <code>and filesize &lt; 5KB</code>.</li>' +
    '<li>Break something on purpose: misspell <code>wide</code>, remove a closing quote, or define a string you never use. Read the error and its line number.</li></ol>',
  rule: [
    'rule Script_Runs_Shell : tutorial',
    '{',
    '    meta:',
    '        author      = "Kestrel SOC"',
    '        description = "Script that creates WScript.Shell and runs a command"',
    '    strings:',
    '        $obj = "WScript.Shell"',
    '        $run = ".Run "',
    '    condition:',
    '        $obj and $run',
    '}'
  ].join('\n'),
  files: [
    {
      name: 'hello.exe', desc: 'A tiny Windows program that prints a greeting. 4,096 bytes.', size: 4096, fill: 'code', seed: 2101,
      pe: { sections: ['.text', '.rdata', '.data'] },
      parts: [{ at: 2048, ascii: 'Hello from Kestrel\u0000' }, { at: 2304, wide: 'Hello from Kestrel\u0000' }, { at: 2400, ascii: 'GetStdHandle\u0000WriteConsoleW\u0000ExitProcess\u0000' }]
    },
    {
      name: 'invoice_note.txt', desc: 'A plain text note. 1,024 bytes.', size: 1024, fill: 'text', fillText: ' ',
      parts: [{ at: 0, ascii: 'INVOICE 55120\nPlease pay this invoice by wire transfer today.\nInvoices received after Friday are paid next month.\nAccounts Payable, Kestrel Manufacturing\n' }]
    },
    {
      name: 'macro_dropper.vbs', desc: 'A VBScript of the kind a malicious attachment drops. Inert text. 2,048 bytes.', size: 2048, fill: 'text', fillText: '\'\n',
      parts: [{ at: 0, ascii: 'Dim sh\r\nSet sh = CreateObject("WScript.Shell")\r\nsh.Run "powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi", 0, False\r\n' }]
    },
    {
      name: 'logo.png', desc: 'An image file. 3,072 bytes.', size: 3072, fill: 'random', seed: 2104,
      parts: [{ at: 0, hex: '89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52' }, { at: 3060, hex: '00 00 00 00 49 45 4E 44 AE 42 60 82' }]
    },
    {
      name: 'updater.dll', desc: 'A small DLL that sets a Run key. Inert. 8,192 bytes.', size: 8192, fill: 'code', seed: 2105,
      pe: { sections: ['.text', '.rdata', '.reloc'], dll: true },
      parts: [{ at: 5120, ascii: 'cmd.exe /c start "" %TEMP%\\upd.exe\u0000' }, { at: 5376, wide: 'Software\\Microsoft\\Windows\\CurrentVersion\\Run\u0000' }, { at: 5500, wide: 'Updater\u0000' }]
    }
  ]
});
