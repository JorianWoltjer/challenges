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

function normalizeUrl(url, webUrl) {
	const web = new URL(webUrl);
	let parsed;
	try {
		parsed = new URL(url);
	} catch {
		return url;
	}

	if (parsed.hostname !== "localhost" && parsed.hostname !== "127.0.0.1") {
		return url;
	}

	parsed.protocol = web.protocol;
	parsed.hostname = web.hostname;
	parsed.port = web.port;
	return parsed.toString();
}

function hookPageEvents(page, id) {
	page.on("console", (msg) => {
		const msgType = msg.type();
		const color = getConsoleColor[msgType] || nothing;
		console.log(`${bold(`[T${id}]>`)} ${color(`console.${msgType}`.padEnd(17))} ${bold("|")} ${msg.text()}`);
	});

	page.on("framenavigated", (frame) => {
		if (frame === page.mainFrame()) {
			console.log(`${bold(`[T${id}]>`)} ${blue("navigating".padEnd(17))} ${bold("|")} ${frame.url()}`);
		}
	});
}

function hookWorkerEvents(worker, id) {
	worker.client.on("Runtime.consoleAPICalled", (args) => {
		const msgType = args.type;
		const color = getConsoleColor[msgType] || nothing;
		console.log(`${bold(`[S${id}]>`)} ${color(`console.${msgType}`.padEnd(17))} ${bold("|")} ${args.args[0].value}`);
	});
}

const tabs = [];
let serviceWorkerCount = 0;

async function handleTargetCreated(target) {
	if (target.type() === "page") {
		if (tabs.length > 5) {
			logMainError("You can't open more than 5 tabs!");
			await this.close();
			process.exit(1);
		}
		tabs.push(target._targetId);
		const id = tabs.length;
		console.log(`${bold(`[T${id}]>`)} ${gray("New tab created!")}`);
		const page = await target.page();
		console.log(`${bold(`[T${id}]>`)} ${blue("navigating".padEnd(17))} ${bold("|")} ${page.url()}`);
		hookPageEvents(page, id);
	} else if (target.type() === "service_worker") {
		serviceWorkerCount++;
		const id = serviceWorkerCount;
		console.log(`${bold(`[S${id}]>`)} ${gray("New Service Worker created!")}`);
		const worker = await target.worker();
		hookWorkerEvents(worker, id);
	}
}

function handleTargetDestroyed(target) {
	if (target.type() === "page") {
		console.log(`${bold(`[T${tabs.indexOf(target._targetId) + 1}]>`)} ${gray("Tab closed!")}`);
	}
}

module.exports = {
	delay,
	handleTargetCreated,
	handleTargetDestroyed,
	logMainInfo,
	logMainError,
	normalizeUrl,
};
