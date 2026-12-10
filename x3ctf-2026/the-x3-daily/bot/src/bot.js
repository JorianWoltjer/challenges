// Thanks https://github.com/kevin-mizu/bot-ctf-template
// Force puppeteer to store everything in the writable tmpfs.
process.env.HOME = "/tmp";

const {
	createBrowserHooks,
	delay,
	logMainInfo,
	logMainError,
} = require("./utils");
const puppeteer = require("puppeteer");

const WEB_URL = process.env.WEB_URL || "http://web";
const FLAG = process.env.FLAG || "CTF{f4k3_fl4g_f0r_t3st1ng}";
const VISIT_TIME = 30_000;

async function goto(url) {
	const browserHooks = createBrowserHooks();
	logMainInfo("Starting the browser...");
	const browser = await puppeteer.launch({
		headless: "new",
		ignoreHTTPSErrors: true,
		args: [
			"--no-sandbox",
			"--disable-gpu",
			"--disable-jit",
			"--disable-wasm",
			"--disable-dev-shm-usage",
			// Just to make hosting your poc a little easier (no LNA/mixed content errors)
			"--disable-features=LocalNetworkAccessChecks",
			`--unsafely-treat-insecure-origin-as-secure=${WEB_URL}`,
			"--allow-running-insecure-content",
		],
		executablePath: "/usr/bin/chromium-browser",
	});

	browser.on("targetcreated", (target) => browserHooks.handleTargetCreated(target, browser));
	browser.on("targetdestroyed", browserHooks.handleTargetDestroyed);

	const [page] = await browser.pages();
	await browserHooks.handleTargetCreated(page.target(), browser);
	await page.setDefaultNavigationTimeout(5000);

	logMainInfo(`Setting the admin flag cookie on ${WEB_URL}...`);
	await page.setCookie({
		name: "flag",
		value: FLAG,
		url: `${WEB_URL}/`,
	});

	logMainInfo(`Going to the user provided link (you'll receive logs in ${VISIT_TIME / 1000}s)...`);
	await page.goto(url);
	await delay(VISIT_TIME);

	logMainInfo("Leaving o/");
	await browser.close();
	browserHooks.flush();
}

process.stdin.on("data", (data) => {
	const url = data.toString().trim();

	if (!url || !(url.startsWith("http://") || url.startsWith("https://"))) {
		logMainError("You provided an invalid URL. It should start with http:// or https://.");
		process.exit(1);
	}

	goto(url)
		.then(() => process.exit(0))
		.catch(() => process.exit(1));
});
