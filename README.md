# My CTF Challenges

This repository hold a collection of all Capture The Flag challenges I've made for public events. Each event has its own directory with challenges. Challenges all include source code and a `solve/` folder with a writeup and solve script. 

Any challenge can be started with the following command inside its directory (assuming you have [Docker](https://www.docker.com/)):

```sh
docker compose up --build
```

For a fully authentic experience, each challenge also has a `release.sh` script that packs the challenge into ZIP files including a `*_handout.zip` file containing what will be given to players as source code.

## Events

#### [x3CTF 2026](x3ctf-2026)

https://ctftime.org/event/3450

* <details>
  <summary><a href="x3ctf-2026/the-x3-daily">Web - The x3 Daily</a>: 1 solve</summary>

  client-side, prototype pollution, Sanitizer API bypass, multipart Range splicing, CSS injection, Blob URL XSS
  </details>
* <details>
  <summary><a href="x3ctf-2026/tier-list">Web - Tier List</a>: 70 solves</summary>

  client-side, Grid.js, Preact JSON VNode injection, XSS
  </details>

---

#### [LakeCTF Quals 2026](lakectf-quals-2026)

https://ctftime.org/event/3474

* <details>
  <summary><a href="lakectf-quals-2026/sagejs">Web - sagejs</a>: 5 solves</summary>

  client-side, DOM clobbering, XSS, sanitizer bypass, payload golf
  </details>
* <details>
  <summary><a href="lakectf-quals-2026/something">Web - something</a>: 9 solves</summary>

  client-side, CSP bypass, JSONP, Same-Origin Method Execution
  </details>
* <details>
  <summary><a href="lakectf-quals-2026/archive">Misc - archive</a>: 5 solves</summary>

  server-side, wget option injection, arbitrary file write, askpass RCE
  </details>

---

#### [National Hacker Cup 2026](national-hackers-cup-2026)

https://nhc.sh/

Platform: https://nhc.ehgn.nl/

* <details>
  <summary><a href="national-hackers-cup-2026/enigma">Crypto - Enigma</a>: 2 solves</summary>

  Morse code, Enigma I, key sheets, message keys
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/locksmith">Crypto - Locksmith</a>: 6 solves</summary>

  HMAC-SHA256, long-key normalization, equivalent keys
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/modus-operandi">Crypto - Modus Operandi</a>: 6 solves</summary>

  AES-CTR, ECB encryption oracle, keystream recovery
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/selfdestruct">Crypto - Selfdestruct</a>: 3 solves</summary>

  textbook RSA, blind signatures, modulus recovery, ASCII constraints
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/braincode.py">Misc - braincode.py</a>: 2 solves</summary>

  Python jail, alternating byte parity, eval, string construction
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/go-playground">Misc - Go Playground</a>: 5 solves</summary>

  Go generate directives, build-time command execution
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/qr-jigsaw">Misc - QR Jigsaw</a>: 13 solves</summary>

  QR structure, image reconstruction, constrained brute force
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/0xcafe">Pwn - 0xcafe</a>: 17 solves</summary>

  stack buffer overflow, adjacent struct fields, command execution
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/braincode.s">Pwn - braincode.s</a>: 1 solve</summary>

  x86-64 shellcode, alternating byte parity, self-modifying code, execve
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/office">Rev - Office</a>: 1 solve</summary>

  Excel formulas, MD5, masked salt, three-byte brute force
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/password-panel">Rev - Password Panel</a>: 8 solves</summary>

  PyInstaller, reversible checks, AES-CBC, Vigenère, Z3
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/what-the-browser-doing">Rev - What the Browser Doin'?</a>: 6 solves</summary>

  service workers, source maps, Unicode filename confusion, PBKDF2, AES-GCM
  </details>
* <details>
  <summary><a href="national-hackers-cup-2026/repair-station">Web - Repair Station</a>: 2 solves</summary>

  CherryPy, RFC 2047 log injection, SQL injection, command execution
  </details>

---

#### [plfanzen CFT 2026](plfanzen-cft-2026)

https://ctftime.org/event/3090

* <details>
  <summary><a href="plfanzen-cft-2026/thank-you-javascript">Web - Thank you JavaScript</a>: N/A solves</summary>

  server-side, Express parameter arrays, SQLite parameter binding, SQL LIKE wildcard, missing await, LiquidJS prototype property leak
  </details>
* <details>
  <summary><a href="plfanzen-cft-2026/web-design">Web - Web Design</a>: N/A solves</summary>

  client-side, sanitize-html parser differential, CSP bypass, UTF-16BE script, Navigation API exfiltration
  </details>

---

#### [De Danske Cybermesterskaber 2026](de-danske-cybermesterskaber-2026)

https://www.cybermesterskaberne.dk/

* <details>
  <summary><a href="de-danske-cybermesterskaber-2026/content-type">Web - Content Type</a>: N/A solves</summary>

  client-side, CORS-safelisted Content-Type confusion, Bleach bypass, ISO-2022-JP mutation XSS, window.name
  </details>

---

#### [BSides Amsterdam 2025](bsides-amsterdam-2025)

https://2025.bsidesams.org/

* <details>
  <summary><a href="bsides-amsterdam-2025/enough">Crypto - Enough</a>: N/A solves</summary>

  repeating-key XOR, four-bit key bytes, known alphabet, key recovery
  </details>
* <details>
  <summary><a href="bsides-amsterdam-2025/proof-of-work">Misc - Proof of Work</a>: N/A solves</summary>

  SHA-256, Bitcoin block headers, double hashing, endianness
  </details>
* <details>
  <summary><a href="bsides-amsterdam-2025/wrap-it-up">Pwn - Wrap it up</a>: N/A solves</summary>

  Unicode length confusion, UTF-8 expansion, stack overflow, alphanumeric shellcode
  </details>
* <details>
  <summary><a href="bsides-amsterdam-2025/hacker-fileserver">Web - Hacker Fileserver</a>: N/A solves</summary>

  AES-ECB inversion, filename sorting oracle, arbitrary PHP upload, command execution
  </details>

---

#### [1337UP LIVE CTF 2024](1337up-live-2024)

https://ctftime.org/event/2446

* <details>
  <summary><a href="1337up-live-2024/global-backups">Web - Global Backups</a>: 1 solve</summary>

  server-side, Bun Shell globbing, Express sessions, Argument Injection
  </details>
* <details>
  <summary><a href="1337up-live-2024/conversationalist">Crypto - Conversationalist</a>: 20 solves</summary>

  cocoon encryption, AES-GCM, nonce-reuse
  </details>

---

#### [Intigriti Monthly XSS Challenges](intigriti-xss)

https://www.intigriti.com/researchers/hackademy/xss-challenges

* <details>
  <summary><a href="intigriti-xss/0725-instant-realtime-communication">July 2025: Instant Realtime Communication</a>: 7 solves</summary>

  DOM clobbering, node flattening, Mutation XSS, DOMPurify bypass, Socket.IO CSP bypass
  </details>
  <ul>
    <li>
      Community writeups:
      <a href="https://skitty.xyz/blog/intigriti-0725/">skitty</a>,
      <a href="https://web.archive.org/web/20250722120625/https://gist.github.com/Siss3l/ea32bb2ac94ea603d0818f2b958449dc">cybersecu</a>
    </li>
  </ul>

* <details>
  <summary><a href="intigriti-xss/1224-fireplace-generator">December 2024: Fireplace Generator</a>: 15 solves</summary>

  CodeIgniter 3, caching format, Mutation XSS, filter bypass
  </details>
  <ul>
    <li>
      Community writeups:
      <a href="https://gg0h.github.io/2024/12/18/Intigriti-1224-Challenge/">gg0h</a>,
      <a href="https://darorck.com/blog/intigriti-1224-challenge-by-jorian/">darorck</a>,
      <a href="https://gist.github.com/sebastianosrt/8d9ac79a988af47cbbabcaad2f36327f">s3bsrt</a>,
      <a href="https://gist.github.com/Siss3l/a2b8de456cc9fbd9fefa4536b69aed69">siss3l</a>,
      <a href="https://sudistark.github.io/2024/12/19/Intigriti-XSS-Challenge-Dec-2024-Solution.html">sudi</a>
    </li>
  </ul>

---
