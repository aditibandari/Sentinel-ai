chrome.storage.local.get(["provider", "apikey"], (data) => {
  if (data.provider) document.getElementById("provider").value = data.provider;
  if (data.apikey) document.getElementById("apikey").value = data.apikey;
});

document.getElementById("save").addEventListener("click", () => {
  const provider = document.getElementById("provider").value;
  const apikey = document.getElementById("apikey").value.trim();

  chrome.storage.local.set({ provider, apikey }, () => {
    const status = document.getElementById("status");
    status.textContent = apikey ? "Saved. Cloud analysis enabled." : "Cleared. Cloud analysis disabled.";
    setTimeout(() => { status.textContent = ""; }, 2000);
  });
});
