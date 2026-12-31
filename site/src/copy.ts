function enableCopy(button: HTMLButtonElement, code: HTMLElement) {
  const label = button.textContent;
  button.hidden = false;
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code.textContent.trimEnd());
      button.textContent = "Copied";
    } catch {
      window.getSelection()?.selectAllChildren(code);
      button.textContent = "Select & copy";
    }
    setTimeout(() => {
      button.textContent = label;
    }, 2200);
  });
}

for (const button of document.querySelectorAll<HTMLButtonElement>(".command button")) {
  enableCopy(button, button.parentElement!.querySelector("code")!);
}

for (const block of document.querySelectorAll("article pre")) {
  const code = block.querySelector("code");
  if (!code) continue;
  const wrapper = document.createElement("div");
  wrapper.className = "snippet";
  const button = document.createElement("button");
  button.textContent = code.classList.contains("language-prompt") ? "Copy prompt" : "Copy";
  block.replaceWith(wrapper);
  wrapper.append(block, button);
  enableCopy(button, code);
}
