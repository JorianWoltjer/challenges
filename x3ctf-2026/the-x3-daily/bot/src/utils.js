// Colors
const bold = (str) => `\x1b[1m${str}\x1b[0m`;
const underline = (str) => `\x1b[4m${str}\x1b[0m`;
const red = (str) => `\x1b[31m${str}\x1b[0m`;
const green = (str) => `\x1b[32m${str}\x1b[0m`;
const yellow = (str) => `\x1b[33m${str}\x1b[0m`;
const blue = (str) => `\x1b[34m${str}\x1b[0m`;
const gray = (str) => `\x1b[2m${str}\x1b[0m`;
const nothing = (str) => str;
const getConsoleColor = { log: green, warn: yellow, error: red };

const logMainInfo = (str) => console.log("\n" + underline(str));
const logMainError = (str) => console.log("\n" + underline(red(str)));

const delay = (time) => new Promise((resolve) => setTimeout(resolve, time));

function createBrowserHooks() {
	const startedAt = process.hrtime.bigint();
	const entries = [];
	const tabs = [];
	let serviceWorkerCount = 0;

	const log = (str) => {
		const elapsed = Number(process.hrtime.bigint() - startedAt) / 1e9;
		entries.push(`${gray(`[+${elapsed.toFixed(3)}s]`)} ${str}`);
	};

	const hookPageEvents = (page, id) => {
		page.on("console", (msg) => {
			const msgType = msg.type();
			const color = getConsoleColor[msgType] || nothing;
			log(`${bold(`[T${id}]>`)} ${color(`console.${msgType}`.padEnd(17))} ${bold("|")} ${msg.text()}`);
		});

		page.on("pageerror", (error) => {
			log(`${bold(`[T${id}]>`)} ${red("pageerror".padEnd(17))} ${bold("|")} ${error.message}`);
		});

		page.on("framenavigated", (frame) => {
			if (frame === page.mainFrame()) {
				log(`${bold(`[T${id}]>`)} ${blue("navigating".padEnd(17))} ${bold("|")} ${frame.url()}`);
			}
		});
	};

	const hookWorkerEvents = (worker, id) => {
		worker.client.on("Runtime.consoleAPICalled", (args) => {
			const msgType = args.type;
			const color = getConsoleColor[msgType] || nothing;
			log(`${bold(`[S${id}]>`)} ${color(`console.${msgType}`.padEnd(17))} ${bold("|")} ${args.args[0].value}`);
		});
	};

	const handleTargetCreated = async (target, browser) => {
		if (target.type() === "page") {
			if (tabs.length > 5) {
				logMainError("You can't open more than 5 tabs!");
				await browser.close();
				process.exit(1);
			}
			tabs.push(target._targetId);
			const id = tabs.length;
			log(`${bold(`[T${id}]>`)} ${gray("New tab created!")}`);
			const page = await target.page();
			log(`${bold(`[T${id}]>`)} ${blue("navigating".padEnd(17))} ${bold("|")} ${page.url()}`);
			hookPageEvents(page, id);
		} else if (target.type() === "service_worker") {
			serviceWorkerCount++;
			const id = serviceWorkerCount;
			log(`${bold(`[S${id}]>`)} ${gray("New Service Worker created!")}`);
			const worker = await target.worker();
			hookWorkerEvents(worker, id);
		}
	};

	const handleTargetDestroyed = (target) => {
		if (target.type() === "page") {
			log(`${bold(`[T${tabs.indexOf(target._targetId) + 1}]>`)} ${gray("Tab closed!")}`);
		}
	};

	const flush = () => {
		for (const entry of entries) {
			console.log(entry);
		}
		entries.length = 0;
	};

	return { flush, handleTargetCreated, handleTargetDestroyed };
}

module.exports = {
	createBrowserHooks,
	delay,
	logMainInfo,
	logMainError,
};
