import express from 'express';
import http from 'http';
import { Server } from 'socket.io';
import path from 'path';
import fs from 'fs';
import bot from './bot.js';

const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.static('public'));
app.use(express.urlencoded({ extended: true }));

function systemMessage(channelId, message) {
  console.log(`${channelId} - \x1b[3m${message}\x1b[0m`);
  io.to(channelId).emit('message', {
    type: 'system',
    text: `<i style="color: #7f8c8d">${message}</i>`,
    timestamp: new Date().toISOString()
  });
}
function userToHtml(user) {
  return `<span style="color: hsl(${user.color}deg, 100%, 50%)">` +
    `${user.username.replace(/</g, '&lt;')}</span>`;
}

// Security headers
app.use(function (req, res, next) {
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-src 'none'; form-action 'self'`
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");

  next();
});

// Endpoints
app.get('/', (req, res) => res.redirect('/login'));
app.get('/login', (req, res) => res.sendFile(path.resolve('public/login.html')));
app.get('/chat/:id', (req, res) => res.sendFile(path.resolve('public/chat.html')));
app.get('/bot', (req, res) => {
  // Add captcha to the bot page (not related to challenge)
  res.setHeader("Content-Security-Policy", res.getHeader("Content-Security-Policy")
    .replace('script-src', "script-src https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/")
    .replace("frame-src 'none'", "frame-src https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/")
    + "; connect-src 'self' https://www.google.com/recaptcha/"
  );
  let html = fs.readFileSync(path.resolve('public/bot.html'), 'utf8');
  if (process.env.RECAPTCHA_SITE_KEY) {
    html = html.replaceAll("KEY_ID", process.env.RECAPTCHA_SITE_KEY)
  } else {
    html = html.replace(/<script src=".*recaptcha.*"><\/script>/, "")
  }
  res.send(html);
});
app.post('/bot', bot);

// Socket.IO
io.on('connection', (socket) => {
  const errorHandler = (handler) => {
    return (...args) => {
      try {
        handler.apply(this, args);
      } catch (e) {
        console.error(e);
        socket.emit("error", e.message || "An error occurred");
      }
    };
  };

  socket.on('join_channel', errorHandler(async (data) => {
    const { channelId, username } = data;

    if (!channelId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(channelId) ||
      !username || typeof username !== 'string') {
      throw new Error('Invalid channel ID or username');
    }

    const sockets = await getSockets(channelId, username);
    const existingUser = sockets.length > 0 ? sockets[0] : null;

    if (existingUser) {
      // Reuse existing socket data if user already exists
      socket.userData = existingUser.userData;
    } else {
      socket.userData = {
        username,
        channelId,
        color: Math.floor(Math.random() * 255)
      };
    }
    socket.join(channelId);

    if (!existingUser) {
      // Only send join message if new user, not if only new socket
      systemMessage(channelId, `${userToHtml(socket.userData)} has joined the channel`);
    }

    await sendUserList(channelId);
  }));

  socket.on('send_message', errorHandler((message) => {
    if (!socket.userData?.channelId) return;

    const { channelId, username, color } = socket.userData;
    console.log(`${channelId} - ${username}: ${message}`);

    io.to(channelId).emit('message', {
      type: 'user',
      username: username,
      color: color,
      text: message,
      timestamp: new Date().toISOString()
    });
  }));

  socket.on('disconnect', errorHandler(async () => {
    if (!socket.userData?.channelId) return;

    const { channelId } = socket.userData;

    const sockets = await getSockets(channelId, socket.userData.username);
    if (sockets.length === 0) {
      // Only send disconnect message if no other sockets for this user
      systemMessage(channelId, `${userToHtml(socket.userData)} has left the channel`);
    }

    sendUserList(channelId);
  }));

  // Helper functions
  async function sendUserList(channelId) {
    const sockets = await io.in(channelId).fetchSockets();
    const uniqueUsers = new Map();

    sockets.forEach(socket => {
      if (socket.userData) {
        uniqueUsers.set(socket.userData.username, {
          username: socket.userData.username,
          color: socket.userData.color
        });
      }
    });

    io.to(channelId).emit('user_list', Array.from(uniqueUsers.values()));
  }

  async function getSockets(channelId, username) {
    const sockets = await io.in(channelId).fetchSockets();
    return sockets.filter(s => s.userData && s.userData.username === username);
  }
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Server running on port ${PORT}`));
