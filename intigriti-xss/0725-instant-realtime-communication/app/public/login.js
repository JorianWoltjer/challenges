localStorage.removeItem("username");

const urlParams = new URLSearchParams(window.location.search);
let channelId = urlParams.get("channel");
if (channelId && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(channelId)) {
  window.location.href = "/login";
  throw new Error("Invalid channel ID");
}

// Join or create a channel
const title = document.getElementById("title");
const button = document.getElementById("button");
if (channelId) {
  title.textContent = `Join Channel (${channelId.slice(0, 6)}...${channelId.slice(-6)})`;
  button.textContent = "Join";
} else {
  title.textContent = `Start a chat 💬`;
  button.textContent = "Create";
}

document.getElementById("login-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const usernameInput = e.target.username;
  const username = usernameInput.value.trim();

  localStorage.setItem("username", username);

  function uuidv4() {
    // Firefox doesn't see localhost as secure context, alternative to crypto.randomUUID()
    return "10000000-1000-4000-8000-100000000000".replace(/[018]/g, c =>
      (+c ^ crypto.getRandomValues(new Uint8Array(1))[0] & 15 >> +c / 4).toString(16)
    );
  }

  channelId ||= crypto.randomUUID?.() || uuidv4();
  window.location.href = `/chat/${channelId}`;
});
