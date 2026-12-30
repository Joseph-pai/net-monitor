'use strict';
const { app, BrowserWindow, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const net = require('net');
const http = require('http');

const DEFAULT_PORT = 7788;
let mainWindow = null;
let serverUrl = null;

function isPortFree(port) {
  return new Promise(resolve => {
    const s = net.createServer();
    s.once('error', () => resolve(false));
    s.once('listening', () => s.close(() => resolve(true)));
    s.listen(port, '127.0.0.1');
  });
}

async function pickPort(preferred) {
  if (await isPortFree(preferred)) return preferred;
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function waitForServer(url, tries = 40) {
  return new Promise(resolve => {
    let n = 0;
    const attempt = () => {
      n += 1;
      const req = http.get(url + '/api/snapshot', res => {
        res.resume();
        resolve(true);
      });
      req.on('error', () => {
        if (n >= tries) resolve(false);
        else setTimeout(attempt, 250);
      });
      req.setTimeout(1000, () => req.destroy());
    };
    attempt();
  });
}

async function ensureServer() {
  if (serverUrl) return serverUrl;
  const port = await pickPort(DEFAULT_PORT);
  process.env.PORT = String(port);
  process.env.NETMON_DATA_DIR = path.join(app.getPath('userData'), 'data');
  process.env.NETMON_PUBLIC_DIR = path.join(__dirname, 'public');
  fs.mkdirSync(process.env.NETMON_DATA_DIR, { recursive: true });
  require('./server.js');
  const url = `http://127.0.0.1:${port}`;
  await waitForServer(url);
  serverUrl = url;
  return url;
}

async function createWindow() {
  const url = await ensureServer();
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 900,
    minWidth: 960,
    minHeight: 640,
    title: '網路上傳監控中心',
    webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true },
  });
  mainWindow.webContents.setWindowOpenHandler(({ url: target }) => {
    if (/^https?:\/\//i.test(target)) shell.openExternal(target);
    return { action: 'deny' };
  });
  mainWindow.on('closed', () => { mainWindow = null; });
  await mainWindow.loadURL(url);
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
  app.whenReady().then(() => {
    createWindow();
    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });
  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}
