SENTINELAI v2.0 — SETUP GUIDE
=============================

This version works fully WITHOUT the local SLM (Layers 1, 2, 3, and the
optional cloud layer all work immediately, no setup needed). The local
SLM (Layer 4 — real in-browser neural model) needs ONE extra file that
I could not download automatically — here's how to add it.

WHY: Chrome extensions are not allowed to load JavaScript CODE from a
remote CDN directly (a security rule, Manifest V3). So the transformers.js
LIBRARY file has to sit inside your extension folder. The AI MODEL itself
(just numbers, not code) is not restricted the same way — it downloads
automatically from Hugging Face's CDN the first time you click "Deep Scan",
then caches locally in your browser for every use after that.

STEP 1 — Download the library file
-----------------------------------
Open this link in your browser:
https://cdn.jsdelivr.net/npm/@xenova/transformers@2.17.2/dist/transformers.min.js

Right-click the page -> "Save As" -> save it as exactly:
transformers.min.js

STEP 2 — Place it in the extension folder
-------------------------------------------
Move that saved file into this same folder, next to manifest.json and
all.js. The folder should now contain:
  manifest.json
  all.js
  popup.html
  popup.js
  transformers.min.js   <- the file you just added

STEP 3 — Reload the extension
-------------------------------
Go to chrome://extensions, click the reload icon on "Local AI Privacy
Firewall", then refresh whatever page you're testing on.

STEP 4 — Test it
-------------------
Type or paste something into any text box, wait for the banner, and
click "Deep Scan (local AI)". The FIRST time you do this, it will take
anywhere from a few seconds to about a minute (downloading the ~90MB
model file once). After that first time, it will be instant and fully
offline, since the model is cached in your browser.

IF DEEP SCAN DOESN'T WORK:
Everything else in the extension (algorithmic detection, keyword
context, redact, rewrite, cloud analysis) still works completely fine
on its own — the Deep Scan button will just show an error in the
console, and you can mention in your report that this layer is
present in the architecture with a documented setup path, even if you
demo primarily with the other layers. This is a normal, honest thing
to note in a limitations section.

OPTIONAL — Cloud layer
------------------------
Click the extension's toolbar icon (puzzle piece -> pin it for easy
access), choose OpenAI or Anthropic, paste your own API key, and save.
The "Analyze with AI (cloud)" button in the banner will now work. This
is entirely optional and off by default.
