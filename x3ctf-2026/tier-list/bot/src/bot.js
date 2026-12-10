// Thanks https://github.com/kevin-mizu/bot-ctf-template
// Force puppeteer to store everything in the writable tmpfs.
process.env.HOME = "/tmp";

const {
	delay,
	handleTargetCreated,
	handleTargetDestroyed,
	logMainInfo,
	logMainError,
	normalizeUrl,
} = require("./utils");
const puppeteer = require("puppeteer");

const WEB_URL = process.env.WEB_URL || "http://web";
const FLAG = process.env.FLAG || "CTF{f4k3_fl4g_f0r_t3st1ng}";
const VISIT_TIME = 5_000;

async function goto(url) {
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

	browser.on("targetcreated", handleTargetCreated.bind(browser));
	browser.on("targetdestroyed", handleTargetDestroyed);

	const [page] = await browser.pages();
	await handleTargetCreated.call(browser, page.target());
	await page.setDefaultNavigationTimeout(5000);

	logMainInfo(`Setting the admin flag cookie on ${WEB_URL}...`);
	await page.setCookie({
		name: "flag",
		value: FLAG,
		url: `${WEB_URL}/`,
	});

	logMainInfo("Going to the user provided link...");
	await page.goto(url);
	await delay(VISIT_TIME);

	logMainInfo("Leaving o/");
	await browser.close();
}

process.stdin.on("data", (data) => {
	const url = data.toString().trim();

	if (!url || !(url.startsWith("http://") || url.startsWith("https://"))) {
		logMainError("You provided an invalid URL. It should start with http:// or https://.");
		process.exit(1);
	}

	const rewritten = normalizeUrl(url, WEB_URL);
	if (rewritten !== url) {
		logMainInfo(`Rewrote localhost URL to ${rewritten}`);
	}

	goto(rewritten)
		.then(() => process.exit(0))
		.catch((error) => {
			logMainError(error.stack || error.toString());
			process.exit(1);
		});
});
