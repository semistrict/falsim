import { dialog, ipcMain, Menu, shell } from "electron";
import { mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { basename, dirname, join } from "node:path";

const types = {
  spec: ["Cluster or Compose", "json", "yaml", "yml"],
  compose: ["Docker Compose", "yaml", "yml"],
  snapshot: ["Snapshot", "snap"],
  report: ["Exploration report", "json"],
  root: ["Root filesystem", "tar", "erofs"],
  mount: [],
};

export function installDialogs(current, origin) {
  function owner(event) {
    const win = current();
    if (
      !win ||
      event.senderFrame !== win.webContents.mainFrame ||
      new URL(event.senderFrame.url).origin !== origin
    )
      throw new Error("Unknown window");
    return win;
  }

  ipcMain.handle("choose", async (event, kind) => {
    const win = owner(event);
    if (kind === "saveSnapshot") {
      const result = await dialog.showSaveDialog(win, {
        defaultPath: "snapshot.snap",
        filters: [{ name: "Snapshot", extensions: ["snap"] }],
      });
      return result.filePath;
    }
    if (!Object.hasOwn(types, kind)) throw new Error("Unknown file type");
    const [name, ...extensions] = types[kind];
    const properties = ["openFile"];
    if (kind === "root" || kind === "mount") properties.push("openDirectory");
    const result = await dialog.showOpenDialog(win, {
      properties,
      filters: name ? [{ name, extensions }] : [],
    });
    return result.filePaths[0];
  });

  ipcMain.handle("save-spec", async (event, name, content) => {
    const win = owner(event);
    JSON.parse(content);
    const { filePath } = await dialog.showSaveDialog(win, {
      defaultPath: basename(name),
      filters: [{ name: "Cluster JSON", extensions: ["json"] }],
    });
    if (!filePath) return;
    const stage = await mkdtemp(join(dirname(filePath), ".falsim-"));
    try {
      const tmp = join(stage, "spec.json");
      await writeFile(tmp, content, { mode: 0o600 });
      await rename(tmp, filePath);
    } finally {
      await rm(stage, { force: true, recursive: true });
    }
    return filePath;
  });

  const command = (label, accelerator, action) => ({
    label,
    accelerator,
    click: () => current()?.webContents.send("command", action),
  });
  Menu.setApplicationMenu(
    Menu.buildFromTemplate([
      { role: "appMenu" },
      {
        label: "File",
        submenu: [
          command("Open Cluster or Compose…", "Cmd+O", "open"),
          { ...command("Save Cluster As…", "Cmd+Shift+S", "save"), id: "save", enabled: false },
          { type: "separator" },
          { role: "close" },
        ],
      },
      { role: "editMenu" },
      { role: "viewMenu" },
      {
        label: "Go",
        submenu: [
          command("Back", "Cmd+[", "back"),
          command("Forward", "Cmd+]", "forward"),
          command("Quick Jump", "Cmd+K", "search"),
          command("Toggle Sidebar", "Cmd+Alt+S", "sidebar"),
        ],
      },
      { role: "windowMenu" },
    ]),
  );
  const save = Menu.getApplicationMenu().getMenuItemById("save");
  return (win) => {
    const update = () => {
      save.enabled = new URL(win.webContents.getURL()).pathname === "/studio";
    };
    win.webContents.on("did-navigate", update);
    win.webContents.on("did-navigate-in-page", update);
    win.on("closed", () => {
      save.enabled = false;
    });
  };
}

export function handleLink(url, origin) {
  const target = new URL(url);
  if (target.origin !== origin && ["https:", "http:"].includes(target.protocol)) {
    void shell.openExternal(target.href);
  }
  return { action: "deny" };
}
