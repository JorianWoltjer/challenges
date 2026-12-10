const username = localStorage.getItem("username");
const channelId = location.pathname.split("/").pop();

if (!username) {
  // Login with username
  window.location.href = `/login?` + new URLSearchParams({ channel: channelId });
  throw new Error("Username not set yet");
}
if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(channelId)) {
  window.location.href = "/login";
  throw new Error("Invalid channel ID");
}

const socket = io();

document.title = `IRC - ${username}@${channelId}`;
document.getElementById("invite-bot").href = `/bot?` + new URLSearchParams({ channel: channelId });

socket.emit("join_channel", { channelId, username });

// Send message
document.addEventListener("submit", (e) => {
  if (e.target.id !== "message-form") return;
  e.preventDefault();

  const messageInput = e.target.message;
  const message = messageInput.value.trim();
  if (message) {
    socket.emit("send_message", message);
    messageInput.value = "";
    messageInput.setAttribute("value", "");
  }
});
document.addEventListener("keydown", (e) => {
  const messageInput = document.querySelector("#message-form input");
  const value = messageInput.value;
  if (document.activeElement !== messageInput) {
    messageInput.focus();
    messageInput.setSelectionRange(value.length, value.length);
  }
  messageInput.setAttribute("value", value);
});

// Receive messages
socket.on("message", (message) => {
  const messageElement = document.createElement("div");
  messageElement.className = "message";

  // timestamp
  const timeSpan = document.createElement("span");
  timeSpan.className = "timestamp";
  timeSpan.textContent = new Date(message.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  messageElement.appendChild(timeSpan);
  // username
  if (message.username) {
    const usernameSpan = document.createElement("span");
    usernameSpan.className = "username";
    usernameSpan.textContent = message.username;
    usernameSpan.style.color = `hsl(${message.color}deg, 100%, 50%)`;
    messageElement.appendChild(usernameSpan);
  }
  // message text (sanitized)
  const textSpan = document.createElement("span");
  textSpan.appendChild(DOMPurify.sanitize(message.text, { RETURN_DOM_FRAGMENT: true, ADD_TAGS: ["iframe"] }));
  messageElement.appendChild(textSpan);

  const chatMessages = document.getElementById("chat-messages");
  chatMessages.appendChild(messageElement);
  chatMessages.scrollTop = chatMessages.scrollHeight;
  document.body.innerHTML = document.body.innerHTML;
});

// Update user list
socket.on("user_list", (users) => {
  const userList = document.getElementById("user-list");
  userList.innerHTML = "";
  users.sort((a, b) => a.color - b.color);

  for (const user of users) {
    const li = document.createElement("li");
    li.textContent = user.username;
    li.style.color = `hsl(${user.color}deg, 100%, 50%)`;
    userList.appendChild(li);
  }
});

// Error handling
socket.on("error", (error) => {
  alert(error);
  location = "/login";
  throw new Error("Error: " + error);
});

// Disconnect from channel
window.addEventListener("beforeunload", () => {
  socket.disconnect();
});

window.addEventListener('pageshow', (event) => {
  if (event.persisted) {
    // The page was loaded from the bfcache
    if (localStorage.getItem("username") !== username) {
      // The username has changed, redirect to login page
      window.location.href = `/login?` + new URLSearchParams({ channel: channelId });
      throw new Error("Username changed");
    }
    // Reconnect to the socket
    socket.connect();
    socket.emit("join_channel", { channelId, username });
  }
});
