import puppeteer from 'puppeteer';

const HOST = 'http://localhost:3000';

const sleep = async (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export default async function handler(req, res) {
  const { channel, 'g-recaptcha-response': grecaptchaResponse } = req.body;
  if (!channel) return res.status(400).json({ error: "Channel is required" });
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(channel))
    return res.status(400).json({ error: "Channel is not a UUID" });

  if (process.env.RECAPTCHA_SECRET_KEY) {
    if (!grecaptchaResponse) {
      return res.status(400).json({ error: "Captcha is required" });
    }
    const recaptchaResponse = await fetch("https://www.google.com/recaptcha/api/siteverify", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        secret: process.env.RECAPTCHA_SECRET_KEY,
        response: grecaptchaResponse,
      }),
    });
    const recaptchaData = await recaptchaResponse.json();
    if (!recaptchaData.success || recaptchaData.score < 0.5) {
      return res.status(400).json({ error: "Captcha failed" });
    }
    console.log("[BOT] Captcha passed");
  }

  res.on('finish', async () => {
    // Runs after the response is sent
    const browser = await puppeteer.launch({
      headless: 'new',
      executablePath: '/usr/bin/chromium',
      args: [
        '--no-sandbox',
        '--disable-dev-shm-usage',
        '--disable-gpu',
        '--js-flags="--noexpose_wasm"',
        '--disable-features=EscapeLtGtInAttributes',  // 😔 (Firefox: about:config -> dom.security.html_serialization_escape_lt_gt=false)
      ],
    });
    const context = await browser.createBrowserContext();
    await context.setCookie({
      name: "flag",
      value: process.env.FLAG,
      domain: HOST.replace(/https?:\/\//, "")
    });
    try {
      const page = await context.newPage();
      await page.setDefaultNavigationTimeout(10_000);
      await page.setDefaultTimeout(10_000);

      page.on("dialog", async dialog => {
        if (dialog.message() === "Channel does not exist") {
          console.log("[BOT] Channel does not exist");
          await dialog.dismiss();
          return;
        }
      });
      // Login
      await page.evaluateOnNewDocument(() => {
        localStorage.setItem('username', "bot");
      });

      // Visit chat
      await sleep(1_000);
      const url = HOST + `/chat/${channel}`;
      console.log(`[BOT] Visiting ${url}...`);
      await page.goto(url);
      await page.waitForSelector("#message-form");
      // Send a message in the chat
      await sleep(1_000);
      await page.type("#message-form input[name='message']", "Beep boop 🤖... Hello everyone!");
      await page.click("#message-form button[type='submit']");

      await sleep(10_000);
      await page.close();
      console.log("[BOT] Successfully invited");
    } catch (e) {
      console.error(e);
      console.log("[BOT] An error occurred");
    }

    await context.close();
    await browser.close();
  });

  // Redirect user back to chat, so they can see the bot
  res.redirect(`/chat/${channel}`);
}