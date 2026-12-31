const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("falsimDesktop", {
  choose: (kind) => ipcRenderer.invoke("choose", kind),
  saveSpec: (name, content) => ipcRenderer.invoke("save-spec", name, content),
  onCommand: (callback) => {
    const listener = (_, command) => callback(command);
    ipcRenderer.on("command", listener);
    return () => ipcRenderer.removeListener("command", listener);
  },
});
