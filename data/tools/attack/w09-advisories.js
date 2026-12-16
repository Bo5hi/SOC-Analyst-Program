SOC_TOOLS.registerData('attack', 'w09-advisories', {
  title: 'Week 9: COPPER FOUNDRY and SLAG RIVER',
  summary: 'The ATT&CK tables of fictional advisories AA27-063A and AA27-048A as layers. Compare the two actors and plan hunts.',
  week: 9,
  intro: 'Both advisories are fictional and were written for this course. Each ATT&CK table is loaded as its own layer, scored 1 per technique, with the advisory\'s "Use" column as the comment.\n\nCompare the actors on a new tab with Create Layer from Other Layers: score expression a > 0 and b > 0 scores 1 every technique both use, which is where one detection pays off twice. a > 0 or b > 0 shows the combined playbook you would hunt for if either actor came after Kestrel.\n\nThe third layer, Kestrel hunt data, scores each advisory technique Kestrel could hunt with data it already collects (Sysmon on servers and Engineering, EDR, proxy, DNS, VPN logs, Windows Security logs, the scheduled task inventory, the email gateway). Techniques with a comment but no score are visibility gaps: the comment says what is missing.\n\nOn Wednesday, record your hunts in a new layer (new tab, Create New Layer, then score the techniques each hunt tested) and create layers from the others to see what is still un-hunted and what Kestrel cannot hunt at all. The Navigator does not save, so do it in one sitting.',
  layers: [
    {
      name: 'AA27-063A COPPER FOUNDRY',
      description: 'Espionage actor targeting engineering data at U.S. industrial manufacturers (fictional advisory, released 4 March 2027).',
      gradient: { min: 0, max: 1, colors: ['#ffffff', '#90caf9', '#1e66c8'] },
      legend: [{ label: 'Used by COPPER FOUNDRY', color: '#1e66c8' }],
      techniques: [
        { id: 'T1190', score: 1, comment: 'Exploits VPN appliance vulnerabilities' },
        { id: 'T1133', score: 1, comment: 'Uses the victim\'s VPN' },
        { id: 'T1078.002', score: 1, comment: 'Signs in with stuffed or stolen domain credentials' },
        { id: 'T1021.001', score: 1, comment: 'RDP from the VPN pool to workstations' },
        { id: 'T1053.005', score: 1, comment: 'SYSTEM task launching the implant' },
        { id: 'T1036.004', score: 1, comment: 'Task names and folders imitate Windows tasks' },
        { id: 'T1003.001', score: 1, comment: 'MiniDump of LSASS through comsvcs.dll' },
        { id: 'T1218.011', score: 1, comment: 'rundll32.exe used to call comsvcs.dll' },
        { id: 'T1071.001', score: 1, comment: 'HTTPS beacon every five minutes' },
        { id: 'T1560.001', score: 1, comment: '7za.exe password-protected archives' },
        { id: 'T1567.002', score: 1, comment: 'Renamed rclone uploads to cloud storage' }
      ]
    },
    {
      name: 'AA27-048A SLAG RIVER',
      description: 'Ransomware-as-a-service affiliates targeting manufacturing and logistics (fictional advisory, released 17 February 2027).',
      gradient: { min: 0, max: 1, colors: ['#ffffff', '#ffab91', '#d84315'] },
      legend: [{ label: 'Used by SLAG RIVER affiliates', color: '#d84315' }],
      techniques: [
        { id: 'T1566.002', score: 1, comment: 'Remittance-themed email with a link to an .iso' },
        { id: 'T1553.005', score: 1, comment: 'Files inside the .iso lack MOTW' },
        { id: 'T1204.002', score: 1, comment: 'User opens the .lnk' },
        { id: 'T1059.001', score: 1, comment: 'Download cradle for the loader' },
        { id: 'T1105', score: 1, comment: 'Loader and tools downloaded from actor servers' },
        { id: 'T1021.002', score: 1, comment: 'PsExec copies itself over ADMIN$' },
        { id: 'T1569.002', score: 1, comment: 'PsExec runs commands as a service' },
        { id: 'T1567.002', score: 1, comment: 'rclone uploads before encryption' },
        { id: 'T1490', score: 1, comment: 'vssadmin deletes shadow copies' },
        { id: 'T1486', score: 1, comment: 'Encryptor run across servers' }
      ]
    },
    {
      name: 'Kestrel hunt data',
      description: 'Advisory techniques Kestrel can hunt with data it already collects (March 2027). Scored = data exists. Comment only = visibility gap.',
      gradient: { min: 0, max: 1, colors: ['#ffffff', '#a5d6a7', '#2e7d32'] },
      legend: [{ label: 'Kestrel has data to hunt this', color: '#2e7d32' }],
      techniques: [
        { id: 'T1190', comment: 'Gap: KST-VPN-01 system and exploit logs are not forwarded to Splunk, and Suricata has no signatures for this appliance' },
        { id: 'T1133', score: 1, comment: 'KST-VPN-01 session log (index=vpn)' },
        { id: 'T1078.002', score: 1, comment: 'VPN log plus Windows Security 4624 on servers and workstations' },
        { id: 'T1021.001', score: 1, comment: '4624 logon type 10 and EDR network events on port 3389' },
        { id: 'T1053.005', score: 1, comment: 'Scheduled task inventory, Task Scheduler 106, Security 4698, EDR persistence view' },
        { id: 'T1036.004', score: 1, comment: 'Task inventory compared with the gold image' },
        { id: 'T1003.001', score: 1, comment: 'Sysmon event 10 on servers and Engineering; EDR access events elsewhere' },
        { id: 'T1218.011', score: 1, comment: 'EDR and Sysmon process creation with command lines' },
        { id: 'T1071.001', score: 1, comment: 'Proxy summary (user agent, user, requests per day) and DNS' },
        { id: 'T1560.001', score: 1, comment: 'EDR new-executable events and command lines' },
        { id: 'T1567.002', score: 1, comment: 'Proxy bytes_out per host and destination' },
        { id: 'T1566.002', score: 1, comment: 'Email gateway logs and proxy' },
        { id: 'T1553.005', comment: 'Gap: no telemetry records Mark-of-the-Web (Zone.Identifier) on files' },
        { id: 'T1204.002', score: 1, comment: 'EDR process tree (explorer.exe launching the payload)' },
        { id: 'T1059.001', score: 1, comment: 'EDR command lines; PowerShell script block logging on servers' },
        { id: 'T1105', score: 1, comment: 'Proxy and EDR file events' },
        { id: 'T1021.002', score: 1, comment: 'Security 5140 and 7045, EDR network events on port 445' },
        { id: 'T1569.002', score: 1, comment: 'System 7045 service installs and EDR' },
        { id: 'T1490', score: 1, comment: 'EDR command lines (vssadmin, wmic shadowcopy)' },
        { id: 'T1486', score: 1, comment: 'EDR file events (mass rename and write)' }
      ]
    }
  ]
});
