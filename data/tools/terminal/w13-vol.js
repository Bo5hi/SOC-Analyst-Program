(function () {
  var S32 = 'C:\\Windows\\System32\\', SVC = 'C:\\Windows\\system32\\svchost.exe';
  var P = [
    [4, 0, 'System', '0xd40055059040', 196, null, null, '2027-04-05 12:48:10', '', ''],
    [92, 4, 'Registry', '0xd400551a3080', 4, null, null, '2027-04-05 12:48:10', '', ''],
    [388, 4, 'smss.exe', '0xd40a70541e40', 2, null, null, '2027-04-05 12:48:10', '\\SystemRoot\\System32\\smss.exe', S32 + 'smss.exe'],
    [512, 500, 'csrss.exe', '0xd4032f2fe0c0', 12, null, 0, '2027-04-05 12:48:13', '%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16', S32 + 'csrss.exe'],
    [588, 500, 'wininit.exe', '0xd40f081f7380', 1, null, 0, '2027-04-05 12:48:13', 'wininit.exe', S32 + 'wininit.exe'],
    [600, 580, 'csrss.exe', '0xd406b01fe880', 14, null, 1, '2027-04-05 12:48:13', '%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16', S32 + 'csrss.exe'],
    [680, 580, 'winlogon.exe', '0xd40f29664980', 5, null, 1, '2027-04-05 12:48:13', 'winlogon.exe', S32 + 'winlogon.exe'],
    [720, 588, 'services.exe', '0xd40711512ac0', 7, null, 0, '2027-04-05 12:48:14', 'C:\\Windows\\system32\\services.exe', S32 + 'services.exe'],
    [740, 588, 'lsass.exe', '0xd40ee5784ec0', 10, null, 0, '2027-04-05 12:48:14', 'C:\\Windows\\system32\\lsass.exe', S32 + 'lsass.exe'],
    [868, 720, 'svchost.exe', '0xd409eb51c180', 19, null, 0, '2027-04-05 12:48:14', 'C:\\Windows\\system32\\svchost.exe -k DcomLaunch -p', S32 + 'svchost.exe'],
    [896, 680, 'fontdrvhost.exe', '0xd40ec957dc40', 5, null, 1, '2027-04-05 12:48:14', '"fontdrvhost.exe"', S32 + 'fontdrvhost.exe'],
    [1012, 720, 'svchost.exe', '0xd406772fda00', 14, null, 0, '2027-04-05 12:48:15', 'C:\\Windows\\system32\\svchost.exe -k RPCSS -p', S32 + 'svchost.exe'],
    [1068, 720, 'svchost.exe', '0xd4007d672980', 8, null, 0, '2027-04-05 12:48:15', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule', S32 + 'svchost.exe'],
    [1124, 680, 'dwm.exe', '0xd404ec1a5bc0', 18, null, 1, '2027-04-05 12:48:15', '"dwm.exe"', S32 + 'dwm.exe'],
    [1204, 720, 'svchost.exe', '0xd40578c07340', 61, null, 0, '2027-04-05 12:48:15', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p', S32 + 'svchost.exe'],
    [1356, 720, 'svchost.exe', '0xd4082e44c4c0', 12, null, 0, '2027-04-05 12:48:15', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -s TermService', S32 + 'svchost.exe'],
    [1460, 720, 'svchost.exe', '0xd40fa9c1ed80', 9, null, 0, '2027-04-05 12:48:16', 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNetworkRestricted -p', S32 + 'svchost.exe'],
    [1588, 720, 'svchost.exe', '0xd4031f8be0c0', 22, null, 0, '2027-04-05 12:48:16', 'C:\\Windows\\system32\\svchost.exe -k LocalService -p', S32 + 'svchost.exe'],
    [1720, 720, 'svchost.exe', '0xd40944a43c80', 6, null, 0, '2027-04-05 12:48:16', 'C:\\Windows\\System32\\svchost.exe -k NetworkService -p', S32 + 'svchost.exe'],
    [1884, 720, 'svchost.exe', '0xd401989d3f40', 11, null, 0, '2027-04-05 12:48:16', 'C:\\Windows\\System32\\svchost.exe -k LocalSystemNetworkRestricted -p', S32 + 'svchost.exe'],
    [2140, 720, 'svchost.exe', '0xd406e4651dc0', 7, null, 0, '2027-04-05 12:48:17', 'C:\\Windows\\System32\\svchost.exe -k utcsvc -p', S32 + 'svchost.exe'],
    [2316, 720, 'svchost.exe', '0xd40921cd3d00', 10, null, 0, '2027-04-05 12:48:17', 'C:\\Windows\\system32\\svchost.exe -k LocalServiceNoNetwork -p', S32 + 'svchost.exe'],
    [2488, 720, 'spoolsv.exe', '0xd4085cbba880', 9, null, 0, '2027-04-05 12:48:17', 'C:\\Windows\\System32\\spoolsv.exe', S32 + 'spoolsv.exe'],
    [3120, 720, 'EdrAgent.exe', '0xd40cb22c7480', 41, null, 0, '2027-04-05 12:48:19', '"C:\\Program Files\\Kestrel EDR\\EdrAgent.exe" --service', 'C:\\Program Files\\Kestrel EDR\\EdrAgent.exe'],
    [3544, 720, 'SearchIndexer.exe', '0xd40849f02940', 17, null, 0, '2027-04-05 12:48:31', 'C:\\Windows\\system32\\SearchIndexer.exe /Embedding', S32 + 'SearchIndexer.exe'],
    [4688, 1204, 'sihost.exe', '0xd407682f7c00', 13, null, 1, '2027-04-05 12:52:33', 'sihost.exe', S32 + 'sihost.exe'],
    [4720, 1068, 'taskhostw.exe', '0xd4038b954300', 9, null, 1, '2027-04-05 12:52:33', 'taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}', S32 + 'taskhostw.exe'],
    [4812, 4760, 'explorer.exe', '0xd40ce3832780', 87, null, 1, '2027-04-05 12:52:34', 'C:\\Windows\\Explorer.EXE', 'C:\\Windows\\explorer.exe'],
    [5480, 4812, 'ms-teams.exe', '0xd40f15a42100', 48, null, 1, '2027-04-05 12:52:51', '"C:\\Program Files\\WindowsApps\\MSTeams_25031.805.3440.5290_x64__8wekyb3d8bbwe\\ms-teams.exe" msteams:system-initiated', 'C:\\Program Files\\WindowsApps\\MSTeams_25031.805.3440.5290_x64__8wekyb3d8bbwe\\ms-teams.exe'],
    [5932, 4812, 'OneDrive.exe', '0xd40d1f88e000', 27, null, 1, '2027-04-05 12:52:49', '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background', 'C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe'],
    [6020, 4812, 'msedge.exe', '0xd40e67473e80', 52, null, 1, '2027-04-05 12:58:02', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'],
    [6088, 6020, 'msedge.exe', '0xd4028f54d840', 14, null, 1, '2027-04-05 12:58:02', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=utility --utility-sub-type=network.mojom.NetworkService --lang=en-US --service-sandbox-type=none', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'],
    [6140, 6020, 'msedge.exe', '0xd40271e5fa80', 21, null, 1, '2027-04-05 12:58:03', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=gpu-process --gpu-preferences=UAAAAAAAAADgAAAEAAAAAAAAAAAAAAAAAABgAAEAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAA', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'],
    [6312, 6020, 'msedge.exe', '0xd40357671ec0', 19, null, 1, '2027-04-05 13:10:44', '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --type=renderer --lang=en-US --js-flags=--ms-user-locale= --renderer-client-id=9', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'],
    [7392, 7316, 'rundll32.exe', '0xd40e7b705ec0', 4, null, 1, '2027-04-05 14:03:50', '"C:\\Windows\\System32\\rundll32.exe" C:\\ProgramData\\IntelGfx\\gfxsvc.dll,Start', S32 + 'rundll32.exe'],
    [7524, 7392, 'svchost.exe', '0xd406d39bef00', 6, null, 1, '2027-04-05 14:03:51', 'C:\\Windows\\System32\\svchost.exe', S32 + 'svchost.exe'],
    [8120, 4812, 'EXCEL.EXE', '0xd4037b0ba540', 31, null, 1, '2027-04-06 13:20:07', '"C:\\Program Files\\Microsoft Office\\Root\\Office16\\EXCEL.EXE" "C:\\Users\\anovak\\Documents\\pump-test-results-Q1.xlsx"', 'C:\\Program Files\\Microsoft Office\\Root\\Office16\\EXCEL.EXE'],
    [9012, 3120, 'winpmem_mini_x64_rc2.exe', '0xd40c79d99e40', 3, null, 0, '2027-04-06 16:47:01', '"C:\\ProgramData\\Kestrel EDR\\LiveResponse\\winpmem_mini_x64_rc2.exe" C:\\ProgramData\\Kestrel EDR\\LiveResponse\\out\\KST-ENG-WS-012_mem.raw', 'C:\\ProgramData\\Kestrel EDR\\LiveResponse\\winpmem_mini_x64_rc2.exe']
  ];
  var EXITED = [
    [4760, 680, 'userinit.exe', '0x1b2c4080', '2027-04-05 12:52:33', '2027-04-05 12:52:58', 1],
    [7316, 4812, 'SpecViewer_Setup.exe', '0x2e6a1340', '2027-04-05 14:03:41', '2027-04-05 14:03:52', 1],
    [7480, 4812, 'SpecViewer_Setup.exe', '0x3a0f7080', '2027-04-05 14:04:15', '2027-04-05 14:04:18', 1],
    [8340, 7524, 'cmd.exe', '0x19d3e0c0', '2027-04-06 15:18:02', '2027-04-06 15:18:04', 1],
    [8352, 8340, 'whoami.exe', '0x2b7f5080', '2027-04-06 15:18:03', '2027-04-06 15:18:03', 1],
    [8604, 7524, 'cmd.exe', '0x30c19340', '2027-04-06 15:25:05', '2027-04-06 15:25:11', 1],
    [8612, 8604, 'rundll32.exe', '0x1f4e2080', '2027-04-06 15:25:06', '2027-04-06 15:25:11', 1],
    [8960, 7524, 'cmd.exe', '0x26d8b0c0', '2027-04-06 16:04:11', '2027-04-06 16:31:10', 1],
    [8968, 8960, 'gfxsync.exe', '0x3c11e340', '2027-04-06 16:04:12', '2027-04-06 16:31:10', 1],
    [9132, 7524, 'cmd.exe', '0x21a07080', '2027-04-06 16:40:57', '2027-04-06 16:40:58', 1],
    [9140, 9132, 'sc.exe', '0x2f93c0c0', '2027-04-06 16:40:58', '2027-04-06 16:40:58', 1]
  ];
  function h(n, k) { var x = (n * 2654435761 + k * 40503) >>> 0; return x; }
  var used = {};
  function poff(pid) { var v = 0x10000000 + (h(pid, 7) % 0x2f000000); v -= v % 0x40; while (used[v]) v += 0x1000; used[v] = 1; return '0x' + v.toString(16); }
  EXITED.forEach(function (e) { used[parseInt(e[3], 16)] = 1; });
  function base(name) { return '0x7ff' + (h(name.length * 97 + name.charCodeAt(0), 3) % 0xfffffff).toString(16) + '0000'; }
  var STD = [['ntdll.dll', 'C:\\Windows\\SYSTEM32\\ntdll.dll', '0x7ffd3b8d0000', '0x217000'], ['KERNEL32.DLL', 'C:\\Windows\\System32\\KERNEL32.DLL', '0x7ffd3a910000', '0xc4000'], ['KERNELBASE.dll', 'C:\\Windows\\System32\\KERNELBASE.dll', '0x7ffd38f80000', '0x3a6000']];
  var processes = P.map(function (p) {
    var o = { pid: p[0], ppid: p[1], name: p[2], offset: p[3], threads: p[4], handles: p[5], session: p[6], wow64: false, create: p[7], cmdline: p[8] || null, path: p[9] || null, poffset: poff(p[0]) };
    if (p[9]) {
      var exe = p[9].split('\\').pop();
      o.dlls = [[base(exe), '0x' + (0x20000 + h(p[0], 5) % 0x80000).toString(16), exe, p[9], p[7]]].concat(STD.map(function (d) { return [d[2], d[3], d[0], d[1], p[7]]; }));
    }
    return o;
  });
  function proc(pid) { return processes.filter(function (x) { return x.pid === pid; })[0]; }
  proc(7392).dlls = proc(7392).dlls.concat([
    ['0x7ffd39f60000', '0x9e000', 'msvcrt.dll', 'C:\\Windows\\System32\\msvcrt.dll', '2027-04-05 14:03:50'],
    ['0x7ffd3b1a0000', '0x149000', 'USER32.dll', 'C:\\Windows\\System32\\USER32.dll', '2027-04-05 14:03:50'],
    ['0x7ffd16a40000', '0x3f000', 'gfxsvc.dll', 'C:\\ProgramData\\IntelGfx\\gfxsvc.dll', '2027-04-05 14:03:50', '9e2b7c41d05f8a63b1c4e7d2903a6f58c1b4d7e0a2f5c8b3d6e9f1a4c7b0d2e5'],
    ['0x7ffd35c10000', '0x10e000', 'WINHTTP.dll', 'C:\\Windows\\SYSTEM32\\WINHTTP.dll', '2027-04-05 14:03:50']
  ]);
  proc(7524).dlls = proc(7524).dlls.concat([
    ['0x7ffd3a0c0000', '0xa4000', 'sechost.dll', 'C:\\Windows\\System32\\sechost.dll', '2027-04-05 14:03:51'],
    ['0x7ffd3a760000', '0x117000', 'RPCRT4.dll', 'C:\\Windows\\System32\\RPCRT4.dll', '2027-04-05 14:03:51'],
    ['0x7ffd3a640000', '0x71000', 'WS2_32.dll', 'C:\\Windows\\System32\\WS2_32.dll', '2027-04-05 14:03:52'],
    ['0x7ffd35c10000', '0x10e000', 'WINHTTP.dll', 'C:\\Windows\\SYSTEM32\\WINHTTP.dll', '2027-04-05 14:03:52'],
    ['0x7ffd39410000', '0x16a000', 'CRYPT32.dll', 'C:\\Windows\\System32\\CRYPT32.dll', '2027-04-05 14:03:52']
  ]);
  proc(7524).handleList = [
    ['0xd40c6a1b2e60', '0x4', 'Event', '0x1f0003', ''],
    ['0xd40c6a1b3a80', '0x44', 'File', '0x100020', '\\Device\\HarddiskVolume3\\Windows\\System32'],
    ['0xd40c6a1c0f10', '0x58', 'Key', '0x20019', 'MACHINE\\SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION'],
    ['0xd40c6a1c4b20', '0x7c', 'Mutant', '0x1f0001', 'IGfxSync_7f3a9c'],
    ['0xd40c6a1c5d30', '0x80', 'File', '0x12019f', '\\Device\\HarddiskVolume3\\ProgramData\\IntelGfx'],
    ['0xd40c6a1c7e40', '0x94', 'Key', '0xf003f', 'USER\\S-1-5-21-3311940215-1650498323-3862015087-1142\\SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\INTERNET SETTINGS'],
    ['0xd40c6a1c9f50', '0xa8', 'Thread', '0x1fffff', 'Tid 7530 Pid 7524'],
    ['0xd40c6a1cb060', '0xb4', 'File', '0x100001', '\\Device\\Afd\\Endpoint']
  ];
  proc(7392).handleList = [
    ['0xd40c6a0f1a20', '0x4', 'Event', '0x1f0003', ''],
    ['0xd40c6a0f2b30', '0x40', 'File', '0x100020', '\\Device\\HarddiskVolume3\\ProgramData\\IntelGfx'],
    ['0xd40c6a0f3c40', '0x6c', 'Process', '0x1fffff', 'svchost.exe Pid 7524'],
    ['0xd40c6a0f4d50', '0x70', 'Thread', '0x1fffff', 'Tid 7530 Pid 7524']
  ];
  EXITED.forEach(function (e) { processes.push({ pid: e[0], ppid: e[1], name: e[2], poffset: e[3], offset: '0xd40' + e[3].slice(2) + '0', threads: 0, handles: null, session: e[6], wow64: false, create: e[4], exit: e[5] }); });

  var memory = {
    image: 'KST-ENG-WS-012_mem.raw', version: '2.7.0',
    info: [['Kernel Base', '0xf8034a000000'], ['DTB', '0x1ad000'], ['Symbols', 'file:///C:/Tools/volatility3/volatility3/symbols/windows/ntkrnlmp.pdb/9C1D5F0E3B8A4F7DA1B2C3D4E5F60718-1.json.xz'], ['Is64Bit', 'True'], ['IsPAE', 'False'], ['layer_name', '0 WindowsIntel32e'], ['memory_layer', '1 FileLayer'], ['KdVersionBlock', '0xf8034ac0f398'], ['Major/Minor', '15.22621'], ['MachineType', '34404'], ['KeNumberProcessors', '8'], ['SystemTime', '2027-04-06 16:47:05+00:00'], ['NtSystemRoot', 'C:\\Windows'], ['NtProductType', 'NtProductWinNt'], ['NtMajorVersion', '10'], ['NtMinorVersion', '0'], ['PE MajorOperatingSystemVersion', '10'], ['PE MinorOperatingSystemVersion', '0'], ['PE Machine', '34404'], ['PE TimeDateStamp', 'Mon Sep 23 05:12:44 2024']],
    processes: processes,
    netscan: [
      ['0xd40c5a1e0a20', 'TCPv4', '0.0.0.0', '135', '0.0.0.0', '0', 'LISTENING', '1012', 'svchost.exe', '2027-04-05 12:48:15'],
      ['0xd40c5a1e1b70', 'TCPv6', '::', '135', '::', '0', 'LISTENING', '1012', 'svchost.exe', '2027-04-05 12:48:15'],
      ['0xd40c5a2f4010', 'TCPv4', '0.0.0.0', '445', '0.0.0.0', '0', 'LISTENING', '4', 'System', '2027-04-05 12:48:16'],
      ['0xd40c5a2f8c30', 'TCPv4', '10.10.30.42', '139', '0.0.0.0', '0', 'LISTENING', '4', 'System', '2027-04-05 12:48:16'],
      ['0xd40c5a31d5a0', 'TCPv4', '0.0.0.0', '3389', '0.0.0.0', '0', 'LISTENING', '1356', 'svchost.exe', '2027-04-05 12:48:15'],
      ['0xd40c5a3a0e80', 'TCPv4', '0.0.0.0', '49664', '0.0.0.0', '0', 'LISTENING', '740', 'lsass.exe', '2027-04-05 12:48:14'],
      ['0xd40c5a3a2d10', 'TCPv4', '0.0.0.0', '49665', '0.0.0.0', '0', 'LISTENING', '588', 'wininit.exe', '2027-04-05 12:48:14'],
      ['0xd40c5a4b1e20', 'UDPv4', '0.0.0.0', '5353', '*', '0', '', '1720', 'svchost.exe', '2027-04-05 12:48:20'],
      ['0xd40c5a4b3f30', 'UDPv4', '0.0.0.0', '5355', '*', '0', '', '1720', 'svchost.exe', '2027-04-05 12:48:20'],
      ['0xd40c5a4c0a40', 'UDPv4', '10.10.30.42', '137', '*', '0', '', '4', 'System', '2027-04-05 12:48:16'],
      ['0xd40c5a4c1b50', 'UDPv4', '10.10.30.42', '138', '*', '0', '', '4', 'System', '2027-04-05 12:48:16'],
      ['0xd40c5a4d2c60', 'UDPv6', '::', '5353', '*', '0', '', '1720', 'svchost.exe', '2027-04-05 12:48:20'],
      ['0xd40c6e2b7a60', 'TCPv4', '10.10.30.42', '51410', '10.20.2.20', '445', 'CLOSED', '4', 'System', '2027-04-06 15:40:01'],
      ['0xd40c6f0d1260', 'TCPv4', '10.10.30.42', '51901', '10.20.2.20', '445', 'ESTABLISHED', '4', 'System', '2027-04-06 16:20:13'],
      ['0xd40c6f4e8a20', 'TCPv4', '10.10.30.42', '50410', '192.0.2.44', '443', 'ESTABLISHED', '5932', 'OneDrive.exe', '2027-04-06 16:30:18'],
      ['0xd40c6f6b3010', 'TCPv4', '10.10.30.42', '50417', '192.0.2.62', '443', 'ESTABLISHED', '5480', 'ms-teams.exe', '2027-04-06 16:12:03'],
      ['0xd40c6f7c2ba0', 'TCPv4', '10.10.30.42', '50415', '192.0.2.61', '443', 'ESTABLISHED', '6088', 'msedge.exe', '2027-04-06 16:41:40'],
      ['0xd40c6f80e5d0', 'TCPv4', '10.10.30.42', '50402', '10.20.1.10', '389', 'ESTABLISHED', '1204', 'svchost.exe', '2027-04-06 16:44:52'],
      ['0xd40c6f83a2e0', 'TCPv4', '10.10.30.42', '51988', '203.0.113.92', '443', 'CLOSED', '7524', 'svchost.exe', '2027-04-06 16:45:31'],
      ['0xd40c6f8b1c70', 'TCPv4', '10.10.30.42', '51994', '203.0.113.92', '443', 'ESTABLISHED', '7524', 'svchost.exe', '2027-04-06 16:46:31'],
      ['0xd40c6f8d0480', 'TCPv4', '10.10.30.42', '50311', '192.0.2.30', '443', 'ESTABLISHED', '3120', 'EdrAgent.exe', '2027-04-06 16:47:00']
    ],
    malfind: [
      { pid: 6312, start: '0x1d8a2a40000', end: '0x1d8a2a4ffff', tag: 'VadS', protection: 'PAGE_EXECUTE_READWRITE', commit: 16, priv: 1, hex: ['00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ................', '00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ................', '00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ................', '00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ................'], disasm: ['0x1d8a2a40000:  add  byte ptr [rax], al', '0x1d8a2a40002:  add  byte ptr [rax], al', '0x1d8a2a40004:  add  byte ptr [rax], al'], dumpSha256: '5f2c8e1a7b3d9046e2c1f8a3b5d7e9024c6a8e1f3b5d7092a4c6e8f1b3d5a7c9' },
      { pid: 7524, start: '0x1f0000', end: '0x22ffff', tag: 'VadS', protection: 'PAGE_EXECUTE_READWRITE', commit: 64, priv: 1, hex: ['4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff 00 00   MZ..............', 'b8 00 00 00 00 00 00 00 40 00 00 00 00 00 00 00   ........@.......', '00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00   ................', '00 00 00 00 00 00 00 00 00 00 00 00 f8 00 00 00   ................'], disasm: ['0x1f0000:  pop  r10', '0x1f0002:  nop', '0x1f0003:  add  byte ptr [rbx], al', '0x1f0005:  add  byte ptr [rax], al'], dumpSha256: 'b7f3c1e09a4d5f62e8a13c7d904b6e2f5a8c1d3e7f09b2a4c6e8d1f3a5b7c9e0' }
    ],
    services: [
      ['0x1f6e3c2a1b0', '12', '1012', 'SERVICE_AUTO_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_SHARE_PROCESS', 'RpcSs', 'Remote Procedure Call (RPC)', 'C:\\Windows\\system32\\svchost.exe -k rpcss -p'],
      ['0x1f6e3c2b2c0', '41', '1068', 'SERVICE_AUTO_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_SHARE_PROCESS', 'Schedule', 'Task Scheduler', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p'],
      ['0x1f6e3c2c3d0', '58', '1356', 'SERVICE_DEMAND_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_SHARE_PROCESS', 'TermService', 'Remote Desktop Services', 'C:\\Windows\\System32\\svchost.exe -k NetworkService'],
      ['0x1f6e3c2d4e0', '77', '2488', 'SERVICE_AUTO_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_OWN_PROCESS', 'Spooler', 'Print Spooler', 'C:\\Windows\\System32\\spoolsv.exe'],
      ['0x1f6e3c2e5f0', '93', '3120', 'SERVICE_AUTO_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_OWN_PROCESS', 'KestrelEdr', 'Kestrel EDR Agent', '"C:\\Program Files\\Kestrel EDR\\EdrAgent.exe" --service'],
      ['0x1f6e3c2f700', '104', '3544', 'SERVICE_AUTO_START', 'SERVICE_RUNNING', 'SERVICE_WIN32_OWN_PROCESS', 'WSearch', 'Windows Search', 'C:\\Windows\\system32\\SearchIndexer.exe /Embedding'],
      ['0x1f6e3c30810', '131', 'N/A', 'SERVICE_DEMAND_START', 'SERVICE_STOPPED', 'SERVICE_WIN32_SHARE_PROCESS', 'wuauserv', 'Windows Update', 'C:\\Windows\\system32\\svchost.exe -k netsvcs -p']
    ]
  };

  var C = 'C:\\Cases\\KST-IR-2027-0406-01\\';
  var csv = function (rows) { return rows.map(function (r) { return r.map(function (v) { v = String(v); return /[",]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; }).join(','); }).join('\r\n') + '\r\n'; };
  var fs = {};
  fs['C:\\Users\\analyst\\'] = { mtime: '2027-04-07 13:05' };
  fs['C:\\Users\\analyst\\Desktop\\'] = {};
  fs['C:\\Users\\analyst\\Documents\\'] = {};
  fs['C:\\Users\\analyst\\Documents\\vol3-cheatsheet.txt'] = { lines: ['Volatility 3 quick reference (Kestrel SOC)', '', 'vol -f <image> windows.info              OS build and capture time', 'vol -f <image> windows.pstree            parent and child processes', 'vol -f <image> windows.psscan            includes exited processes', 'vol -f <image> windows.cmdline           command lines', 'vol -f <image> windows.netscan           connections with owning PID', 'vol -f <image> windows.malfind [--pid N] [--dump]', 'vol -f <image> windows.dlllist --pid N', 'vol -f <image> windows.handles --pid N', 'vol -f <image> windows.svcscan', '', 'Add -r csv for machine-readable output. Add -o <folder> to choose where --dump writes.', 'Filter output in PowerShell:  vol ... | Select-String 7524'] };
  fs['C:\\Cases\\'] = {};
  fs[C] = { mtime: '2027-04-07 13:10' };
  fs[C + 'README.txt'] = { mtime: '2027-04-07 13:10', lines: ['Case KST-IR-2027-0406-01  KST-ENG-WS-012 (anovak, 10.10.30.42)', 'Offline forensic workstation KST-IT-WS-014. Evidence is read-only.', '', 'evidence\\item01   memory image (WinPmem, 2027-04-06 16:47 UTC)', 'evidence\\item02   KAPE triage container (2027-04-06 17:10 UTC)', 'custody\\          chain of custody form and transfer log (audit these)', 'triage\\EZParser\\  KAPE !EZParser output for this afternoon\'s disk work', 'work\\             your working folder (writable): dumps, notes, exports', '', 'Volatility 3 is on the PATH as vol. All Volatility times are UTC;', 'this workstation shows file times in CDT (UTC-5).'] };
  fs[C + 'evidence\\'] = { mtime: '2027-04-06 17:40' };
  fs[C + 'evidence\\item01\\'] = { mtime: '2027-04-06 16:52' };
  fs[C + 'evidence\\item01\\KST-ENG-WS-012_mem.raw'] = { size: 34359738368, readonly: true, mtime: '2027-04-06 16:52:14', birth: '2027-04-06 16:47:02', sha256: '13ec4a170bdec25a4de3f739729a3e70e16fa0bfc4ec1d9b693b9957bbca0ee1', sha1: '6f0e1b9a3c27d84e5f19a0b2c3d4e5f60718293a', md5: '8d3f2a61c9e04b7f15a2c6e9d0b4f387', fileType: 'data' };
  fs[C + 'evidence\\item02\\'] = { mtime: '2027-04-06 17:31' };
  fs[C + 'evidence\\item02\\KST-ENG-WS-012_triage.vhdx'] = { size: 2914516992, readonly: true, mtime: '2027-04-06 17:31:40', birth: '2027-04-06 17:10:05', sha256: 'a41c7e9f2b05d836e1f4a9c2b7d05e38f6a1c4e9b2d7f0a3c5e8b1d4f7a0c2e6', sha1: '02747f67e8ae6f976cbfb85c8043f26154c84f34', md5: 'e5b1c9d2f7a04386b2e1d9c0f4a7b358', fileType: 'Microsoft Disk Image eXtended, by .NET DiscUtils' };
  fs[C + 'custody\\'] = { mtime: '2027-04-07 14:10' };
  fs[C + 'custody\\custody-form.csv'] = { mtime: '2027-04-07 14:10', content: csv([['Item', 'Description', 'Collected', 'Method', 'WriteBlocker', 'SHA256AtAcquisition', 'SHA256AtVerification'],
    ['01', 'Memory image of KST-ENG-WS-012, file KST-ENG-WS-012_mem.raw, 34,359,738,368 bytes', '2027-04-06 16:47 UTC, Marcus Chen, via EDR live response session LR-5521', 'WinPmem (winpmem_mini_x64_rc2.exe), uploaded to SOC evidence share', 'N/A (live memory)', '13ec4a170bdec25a4de3f739729a3e70e16fa0bfc4ec1d9b693b9957bbca0ee1', '13ec4a170bdec25a4de3f739729a3e70e16fa0bfc4ec1d9b693b9957bbca0ee1'],
    ['02', 'KAPE triage container KST-ENG-WS-012_triage.vhdx, 2,914,516,992 bytes', '2027-04-06 17:10 UTC, Marcus Chen, via EDR live response session LR-5521', 'KAPE, target KapeTriage, VHDX output', 'N/A (live logical collection)', '02747f67e8ae6f976cbfb85c8043f26154c84f34', '02747f67e8ae6f976cbfb85c8043f26154c84f34'],
    ['03', '512 GB NVMe SSD removed from KST-ENG-WS-012, S/N 7F3K2209114; image KST-ENG-WS-012_disk.E01 (BitLocker recovery key retrieved from Entra ID, recorded in case notes)', '2027-04-07 09:15, Jordan Smith, SOC lab bench 2', 'FTK Imager 4.7, E01, verify on (MD5 and SHA-1 of source matched image); SHA-256 values below are of the .E01 file', 'None', 'ccfc70256315465d2bad16958c2d94e09bb631608afadf80796eb2c6fb8570ca','ccfc70256315465d2bad16958c2d94e09bb631608afadf80796eb2c6fb8570ca']]) };
  fs[C + 'custody\\transfer-log.csv'] = { mtime: '2027-04-07 14:10', content: csv([['Row', 'DateTime', 'Items', 'ReleasedBy', 'ReceivedBy', 'Purpose'],
    ['1', '2027-04-06 17:30 UTC', '01, 02', 'Marcus Chen (signed)', 'Dana Whitfield (signed)', 'Store in SOC evidence locker L-2'],
    ['2', '2027-04-07 13:10 UTC', '01, 02', 'Dana Whitfield (signed)', 'Marcus Chen (blank)', 'Analysis on offline forensic workstation'],
    ['3', '2027-04-07 13:40 UTC', '01, 02', 'Jordan Smith (signed)', 'Dana Whitfield (signed)', 'Return to locker L-2'],
    ['4', '2027-04-07 14:05 UTC', '03', 'Jordan Smith (signed)', 'Marcus Chen (signed)', 'Imaging with FTK Imager'],
    ['5', '2027-04-07 13:55 UTC', '03 and its E01 image', 'Marcus Chen (signed)', 'Dana Whitfield (signed)', 'Store in locker L-2']]) };
  fs[C + 'triage\\'] = { mtime: '2027-04-07 09:02' };
  fs[C + 'triage\\EZParser\\'] = { mtime: '2027-04-07 09:02' };
  [['KST-ENG-WS-012_PECmd_Output.csv', 'w13-vol--pecmd'], ['KST-ENG-WS-012_Amcache_UnassociatedFileEntries.csv', 'w13-vol--amcache'], ['KST-ENG-WS-012_MFTECmd_MFT_Output.csv', 'w13-vol--mft'], ['KST-ENG-WS-012_EvtxECmd_Output.csv', 'w13-vol--evtx']].forEach(function (f) { fs[C + 'triage\\EZParser\\' + f[0]] = { blob: f[1], mtime: '2027-04-07 09:02', readonly: true }; });
  fs[C + 'work\\'] = { mtime: '2027-04-07 13:12' };
  fs['C:\\Tools\\volatility3\\vol.exe'] = { size: 108544, fileType: 'PE32+ executable (console) x86-64, for MS Windows' };
  fs['C:\\Windows\\'] = {};
  fs['C:\\Windows\\System32\\'] = {};

  SOC_TOOLS.registerData('terminal', 'w13-vol', {
    title: 'Volatility 3: KST-ENG-WS-012 memory (Week 13 Day 2)',
    flavor: 'powershell', hostname: 'KST-IT-WS-014', domain: 'KESTREL', user: 'analyst', now: '2027-04-07 14:30:00', utcOffset: -300, tzName: 'CDT',
    brief: '<p>Case KST-IR-2027-0406-01. You are on the offline forensic workstation <strong>KST-IT-WS-014</strong> with the evidence for KST-ENG-WS-012. Start with <code>cd C:\\Cases\\KST-IR-2027-0406-01</code> and read <code>README.txt</code>. Run Volatility 3 as <code>vol -f &lt;image&gt; &lt;plugin&gt;</code>, audit the custody CSVs, and find what the Week 13 Day 2 lab asks for. Evidence is read-only; write into <code>work</code>.</p>',
    motd: ['PowerShell 7.4.6', 'KST-IT-WS-014  offline forensic workstation (no network)  Kestrel SOC', 'Evidence for KST-IR-2027-0406-01 is mounted read-only under C:\\Cases.'],
    hints: [
      { cmd: 'cd C:\\Cases\\KST-IR-2027-0406-01', note: 'The case folder' },
      { cmd: 'Get-ChildItem -Recurse -File | Select-Object FullName, Length', note: 'Everything in the case' },
      { cmd: 'Import-Csv .\\custody\\transfer-log.csv | Format-Table', note: 'Read the transfer log as a table' },
      { cmd: 'Get-FileHash .\\evidence\\item01\\KST-ENG-WS-012_mem.raw', note: 'Verify the image hash' },
      { cmd: 'vol -f .\\evidence\\item01\\KST-ENG-WS-012_mem.raw windows.info', note: 'Confirm the image and capture time' },
      { cmd: 'vol -f .\\evidence\\item01\\KST-ENG-WS-012_mem.raw windows.pstree', note: 'Process tree' }
    ],
    defaults: { owner: 'BUILTIN\\Administrators', mtime: '2027-04-06 18:00' },
    writable: ['C:\\Users\\analyst', C + 'work'],
    data: { memory: memory },
    programs: {
      vol: { summary: 'Volatility 3 memory forensics. vol -f IMAGE PLUGIN [--pid N] [--dump]. Plugins: windows.info, pslist, pstree, psscan, cmdline, netscan, malfind, dlllist, handles, svcscan. Options: -r csv|json|quick|pretty, -o OUTPUT_DIR.', usage: 'vol [-r RENDERER] [-o OUTPUT_DIR] -f IMAGE PLUGIN [--pid PID ...] [--dump]', engine: 'volatility', displayName: 'vol', version: '2.7.0', source: 'C:\\Tools\\volatility3\\vol.exe', delay: 1500 }
    },
    fs: fs
  });
})();
