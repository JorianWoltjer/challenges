const urlParams = new URLSearchParams(window.location.search);
const channelId = urlParams.get("channel");
const form = document.getElementById("invite-form");

if (channelId) {
  // Lock input if channelId is provided in the URL
  const channelInput = form.channel;
  channelInput.value = channelId;
  channelInput.readOnly = true;
  form.button.focus();
}

function recaptchaSubmit(token) {
  form.requestSubmit();
}
