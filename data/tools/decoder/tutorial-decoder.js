SOC_TOOLS.registerData('decoder', 'tutorial-decoder', {
  title: 'Tutorial: your first recipes',
  brief: '<p>A recipe is a list of operations. Drag operations from the <strong>Operations</strong> list on the left into the <strong>Recipe</strong>. The text in the <strong>Input</strong> pane goes into the first operation, each operation hands its output to the next, and the <strong>Output</strong> pane shows the result. With <strong>Auto Bake</strong> ticked (under the recipe) the output updates as you type; untick it and press <strong>BAKE!</strong> for very large inputs.</p>' +
    '<ol><li>Sample 1 opens with <strong>From Base64</strong> already in the recipe. Read the output.</li>' +
    '<li>Load each of the other samples from the Evidence list. For each one, clear the recipe (trash can icon above the recipe), drag in <strong>Magic</strong> and read its suggestions; click one to load that recipe. Then rebuild it yourself from the Operations list (type in the Search box above it) so you know why it works.</li>' +
    '<li>Use the pause icon on an operation to switch it off without deleting it, and drag operations up and down to reorder them.</li>' +
    '<li>When a recipe works, press <strong>Save recipe</strong> (the save icon above the recipe), give it a name and save it in your browser. The same dialog shows the recipe in Chef format, which you can copy into your notes. <strong>Load recipe</strong> brings it back later.</li></ol>',
  samples: [
    { label: '1. Base64', text: 'S2VzdHJlbCBTT0MgdHJhaW5pbmc6IGRlY29kaW5nIGlzIGp1c3QgcmV2ZXJzaW5nIGFuIGVuY29kaW5nLg==', note: 'Base64: letters, digits, + and /, often ending in = or ==. Loads with From Base64 in the recipe.', recipe: "From_Base64('A-Za-z0-9%2B/%3D',true,false)" },
    { label: '2. Hex bytes', text: '4b 53 54 2d 46 49 4e 2d 57 53 2d 30 31 34 20 63 6f 6e 74 61 63 74 65 64 20 31 39 38 2e 35 31 2e 31 30 30 2e 32 30 31', note: 'Pairs of hex digits are bytes. Add From Hex.' },
    { label: '3. URL encoded twice', text: 'https%3A%2F%2Fportal.kestrelmfg.example%2Flogin%3Fnext%3D%252Fadmin%252Fusers', note: 'Look at %252F after one URL Decode. %25 is the percent sign itself, so this was encoded twice. Add a second URL Decode.' },
    { label: '4. ROT13', text: 'Gur cnffjbeq vf abg va gur rznvy. Pnyy gur uryc qrfx ng rkg 4400.', note: 'Letters shifted 13 places. ROT13 undoes itself.' },
    { label: '5. XOR with a one-byte key', text: '484f4b49454417425e5e5a59100505494e44075f5a4e4b5e4f045e4f595e0541480549424f494115434e1761797e076c6364077d79071a1b1e', note: 'Malware often XORs its configuration with a short key. Try From Hex, then XOR with key 2a and the key format set to HEX.' },
    { label: '6. Defanged IOCs', text: 'Block hxxps://payroll-kestrel[.]test/login and hxxp://198[.]51[.]100[.]180/check.\nThe sender was hr-notice[@]payroll-kestrel[.]test from 198.51.100.180.', note: 'Fang URL restores [.] and hxxp but not [@]: add Find / Replace (SIMPLE STRING) for that. Then try Extract URLs, Extract IP addresses (Unique) and Extract email addresses.' },
    { label: '7. Hash a string', text: 'Kestrel', note: 'Hashes are computed over bytes. Try MD5, SHA1 and SHA2 (size 256). Add a space at the end of the input and watch every hash change completely.' }
  ]
});
