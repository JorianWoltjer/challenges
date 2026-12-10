# Instant Realtime Communication

This challenge was published as the
[Intigriti July XSS Challenge (0725)](https://jorianwoltjer.com/blog/p/ctf/intigriti-xss-challenge/0725).

See [WRITEUP.md](solve/WRITEUP.md) for a detailed writeup of the vulnerabilities. The same folder contains [xss_server.py](solve/xss_server.py) that when visiting while logged-in, triggers an `alert(origin)`, as well as [solve.py](solve/solve.py) which does the full logic of triggering the bot and receiving a flag.

TLDR; using tables to re-order the DOM and let DOMPurify insert into an `<iframe>` by accident, allowing standard Mutation XSS, then bypass the CSP using an error message in Socket.IO polling.

## Deployment Notes

Ignore [docker-compose.dummy.yml](docker-compose.dummy.yml), it is only used in the source code ZIP that players get to run it locally, not to deploy the real challenge.  
As seen in [docker-compose.yml](docker-compose.yml), there are two variables for `RECAPTCHA_SITE_KEY` and `RECAPTCHA_SECRET_KEY`. These have been set to ones generated on my personal account, but have a monthly limit of 10,000 uses, which may or may not be enough for hosting the Intigriti challenge. Therefore, it is recommended to [create a key](https://cloud.google.com/recaptcha/docs/create-key-website#create-key) on Intigriti's own Google Cloud account and fill its values into these variables.

The Docker image pins the event-era Node/Alpine runtime so its Chromium version
retains the HTML serialization behavior required by the intended Mutation XSS.

## Instructions for Players

The intended solution works on both Firefox and Chromium, but very recent versions of Chrome are shipping with a feature that blocks the Mutation XSS from working (https://groups.google.com/a/chromium.org/g/blink-dev/c/gE6K8-jDWyE). It can be disabled with the `--disable-features=EscapeLtGtInAttributes` startup flag, and then check https://escape-lt-gt-check.glitch.me/ to check if it correctly does "NOT escape". Because this can create some confusion I want to add the following bullet point to the main challenge instructions:

* Should work on the latest version of **Firefox** and **Chromium**. Due to recent changes, the `--disable-features=EscapeLtGtInAttributes` startup flag is required for Chrome, and in Firefox set `dom.security.html_serialization_escape_lt_gt=false` in `about:config` ([this check should say "does NOT escape"](https://escape-lt-gt-check.glitch.me/)).

The goal of the challenge is to steal the flag in the bot's cookie (see [bot.js](app/bot.js#L48)).

The solvers target `http://localhost:3000` by default. Set `HOST` for a
different target. If Docker maps the service to a different host port, also
set `BROWSER_HOST` to the URL the bot can reach from inside its container.

## Hints

1. My identifiers are no longer unique, how on earth will I tell them apart?  
   -> This hints at clobbering the normally unique IDs, matching the first element it finds
2. To script or not to script, let's make a poll to decide this question.  
   -> This hints at using Socket.IO polling in order to bypass the CSP that prevents running arbitrary JavaScript
3. How many tables can you stack before the whole thing falls over?  
   -> This hints at the Mutation XSS part where node flattening causes a deeply nested element to break fall down to before the first table
