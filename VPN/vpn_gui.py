# -*- coding: utf-8 -*-
"""VPN — графическая панель управления бесплатным прокси (Xray)."""
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import winreg
import ctypes

import tkinter as tk
from tkinter import ttk
from tkinter import messagebox

PACK = os.path.dirname(os.path.abspath(__file__))
XRAY = os.path.join(PACK, 'xray.exe')
CONFIGS = os.path.join(PACK, 'configs')
NODES_FILE = os.path.join(PACK, 'nodes.json')
LOG_DIR = os.path.join(PACK, 'logs')
PID_FILE = os.path.join(PACK, 'xray.pid')
STATE_FILE = os.path.join(PACK, 'state.json')
REG_PATH = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
PROXY_ADDR = '127.0.0.1:10809'
CURL = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'curl.exe')
CREATE_NO_WINDOW = 0x08000000

BG = '#12141a'
CARD = '#1b1e27'
CARD2 = '#242836'
FG = '#e9ecf3'
MUTED = '#8b93a7'
ACCENT = '#4c8dff'
GREEN = '#27c07a'
RED = '#f0605d'
AMBER = '#f0a53c'

KIND_COLOR = {'vmess': '#a78bfa', 'vless': '#38bdf8', 'ss': '#34d399', 'trojan': '#fb923c'}
KIND_NAME = {'vmess': 'VMess', 'vless': 'VLESS', 'ss': 'Shadowsocks', 'trojan': 'Trojan'}


# ---------------------------------------------------------------- утилиты ОС
def _net_refresh():
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)
        wininet.InternetSetOptionW(0, 37, 0, 0)
    except Exception:
        pass


def set_system_proxy(enable: bool):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, 'ProxyEnable', 0, winreg.REG_DWORD, 1 if enable else 0)
        if enable:
            winreg.SetValueEx(k, 'ProxyServer', 0, winreg.REG_SZ, PROXY_ADDR)
            winreg.SetValueEx(
                k, 'ProxyOverride', 0, winreg.REG_SZ,
                '<local>;localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;'
                '172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;'
                '172.30.*;172.31.*')
    _net_refresh()


def proxy_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH) as k:
            v, _ = winreg.QueryValueEx(k, 'ProxyEnable')
            return bool(v)
    except Exception:
        return False


def _pid_alive(pid: int) -> bool:
    try:
        r = subprocess.run(['tasklist', '/FI', f'PID eq {pid}', '/FO', 'CSV', '/NH'],
                           capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW)
        return 'xray.exe' in (r.stdout or '').lower()
    except Exception:
        return False


def tracked_pid():
    try:
        with open(PID_FILE, 'r', encoding='ascii') as f:
            pid = int(f.read().strip().split()[0])
        return pid if _pid_alive(pid) else None
    except Exception:
        return None


def kill_xray():
    pid = tracked_pid()
    if pid is not None:
        try:
            subprocess.run(['taskkill', '/F', '/PID', str(pid)], capture_output=True, timeout=5,
                           creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
    # на случай, если pid-файл потерян — гасим только xray из нашей папки
    try:
        ps = ("Get-Process xray -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '"
              + XRAY.replace("'", "''") + "' } | Stop-Process -Force")
        subprocess.run(['powershell.exe', '-NoProfile', '-Command', ps], capture_output=True, timeout=10,
                       creationflags=CREATE_NO_WINDOW)
    except Exception:
        pass
    try:
        os.remove(PID_FILE)
    except Exception:
        pass


def _port_open(port: int, timeout=3.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.3):
                return True
        except Exception:
            time.sleep(0.12)
    return False


def curl(url: str, max_time: int, proxy: bool = True):
    """Возвращает (http_code, seconds, bytes)."""
    cmd = [CURL, '-sS', '-o', 'NUL', '-m', str(max_time), '-w', '%{http_code} %{time_total} %{size_download}']
    if proxy:
        cmd += ['-x', f'http://{PROXY_ADDR}']
    cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=max_time + 5, creationflags=CREATE_NO_WINDOW)
        parts = (r.stdout or '').split()
        if len(parts) == 3:
            return parts[0], float(parts[1]), int(float(parts[2]))
    except Exception:
        pass
    return '000', 0.0, 0


def read_trace():
    """IP и страну выхода узнаём через прокси."""
    try:
        r = subprocess.run([CURL, '-sS', '-m', '8', '-x', f'http://{PROXY_ADDR}', 'https://www.cloudflare.com/cdn-cgi/trace'],
                           capture_output=True, text=True, timeout=12, creationflags=CREATE_NO_WINDOW)
        data = {}
        for line in (r.stdout or '').splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                data[k.strip()] = v.strip()
        return data.get('ip', ''), data.get('loc', '')
    except Exception:
        return '', ''


# ---------------------------------------------------------------- логика
class VpnCore:
    def __init__(self, ui_q: queue.Queue):
        self.q = ui_q
        self.lock = threading.Lock()
        self.cancel = threading.Event()
        self.busy = False            # идёт подключение/проверка
        self.connected = False
        self.node = None
        self.nodes = self._load_nodes()

    @staticmethod
    def _load_nodes():
        with open(NODES_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)

    def log(self, msg: str):
        self.q.put(('log', msg))

    # --- низкоуровневый запуск узла
    def _spawn(self, node):
        kill_xray()
        cfg = os.path.join(CONFIGS, node['file'])
        if not os.path.exists(cfg):
            return False
        logf = open(os.path.join(LOG_DIR, 'xray.log'), 'w', encoding='utf-8', errors='ignore')
        p = subprocess.Popen([XRAY, 'run', '-c', cfg], stdout=logf, stderr=subprocess.STDOUT,
                             cwd=PACK, creationflags=CREATE_NO_WINDOW)
        with open(PID_FILE, 'w', encoding='ascii') as f:
            f.write(str(p.pid))
        if not _port_open(10809, 3.0):
            kill_xray()
            return False
        return True

    def _save_state(self, node):
        try:
            st = dict(node)
            st['connected_at'] = time.strftime('%Y-%m-%d %H:%M:%S')
            with open(STATE_FILE, 'w', encoding='utf-8') as f:
                json.dump(st, f, ensure_ascii=False, indent=1)
        except Exception:
            pass

    # --- подключение
    def start_connect(self, nodes):
        if self.busy:
            return
        self.cancel.clear()
        self.busy = True
        threading.Thread(target=self._connect_worker, args=(list(nodes),), daemon=True).start()

    def _connect_worker(self, nodes):
        try:
            self.q.put(('phase', 'connecting'))
            self.log('Подключение… проверяю узлы по очереди')
            set_system_proxy(False)
            for i, node in enumerate(nodes):
                if self.cancel.is_set():
                    break
                self.q.put(('node_state', node['n'], 'проверка…'))
                self.q.put(('hint', f"Пробую {node['title']}…"))
                ok_spawn = self._spawn(node)
                ok_google = ok_yt = False
                if ok_spawn:
                    code, dt, _ = curl('https://www.google.com/generate_204', 8)
                    ok_google = (code == '204')
                    if ok_google:
                        code2, dt2, _ = curl('https://www.youtube.com/', 12)
                        ok_yt = (code2 == '200')
                if self.cancel.is_set():
                    break
                if ok_google and ok_yt:
                    with self.lock:
                        self.connected = True
                        self.node = node
                    set_system_proxy(True)
                    self._save_state(node)
                    self.q.put(('node_state', node['n'], 'активен'))
                    self.q.put(('connected', node))
                    self.log(f"Подключено: {node['title']} ({node['host']}:{node['port']})")
                    return
                self.q.put(('node_state', node['n'], 'не отвечает'))
                self.log(f"Узел {node['title']} не подошёл ({'Google' if not ok_google else 'YouTube'})")
                kill_xray()
            # ничего не подошло или отмена
            kill_xray()
            set_system_proxy(False)
            with self.lock:
                self.connected = False
                self.node = None
            try:
                os.remove(STATE_FILE)
            except Exception:
                pass
            if self.cancel.is_set():
                self.q.put(('disconnected', 'Отменено'))
            else:
                self.q.put(('disconnected', 'Ни один узел не ответил'))
                self.log('Не удалось подключиться: все проверенные узлы не ответили. Попробуйте позже.')
        finally:
            self.busy = False
            self.q.put(('phase', 'idle'))

    # --- отключение
    def start_disconnect(self):
        self.cancel.set()
        threading.Thread(target=self._disconnect_worker, daemon=True).start()

    def _disconnect_worker(self):
        while self.busy:
            time.sleep(0.05)
        kill_xray()
        set_system_proxy(False)
        with self.lock:
            self.connected = False
            self.node = None
        try:
            os.remove(STATE_FILE)
        except Exception:
            pass
        self.log('VPN выключен, системный прокси отключён')
        self.q.put(('disconnected', 'Выключено'))

    # --- проверка всех узлов
    def start_check(self):
        if self.busy:
            return
        self.cancel.clear()
        self.busy = True
        threading.Thread(target=self._check_worker, daemon=True).start()

    def _check_worker(self):
        try:
            self.log('Проверка всех узлов (VPN на это время выключен)…')
            self.q.put(('phase', 'checking'))
            kill_xray()
            set_system_proxy(False)
            with self.lock:
                self.connected = False
                self.node = None
            try:
                os.remove(STATE_FILE)
            except Exception:
                pass
            self.q.put(('disconnected', 'Проверка узлов'))
            good = 0
            total = len(self.nodes)
            for i, node in enumerate(self.nodes):
                if self.cancel.is_set():
                    break
                self.q.put(('node_state', node['n'], 'проверка…'))
                self.q.put(('check_progress', i + 1, total))
                ok_spawn = self._spawn(node)
                res = None
                if ok_spawn:
                    code, dt, _ = curl('https://www.google.com/generate_204', 8)
                    if code == '204':
                        code2, dt2, _ = curl('https://www.youtube.com/', 12)
                        if code2 == '200':
                            res = ('работает', int((dt + dt2) * 500), f'{int(dt * 1000)} мс')
                        else:
                            res = ('нет YouTube', int(dt * 1000), f'{int(dt * 1000)} мс')
                    else:
                        res = ('не отвечает', 0, '—')
                else:
                    res = ('не отвечает', 0, '—')
                if res[0] == 'работает':
                    good += 1
                self.q.put(('node_result', node['n'], res[0], res[1], res[2]))
                kill_xray()
            self.log(f'Проверка завершена: рабочих узлов {good} из {total}')
            self.q.put(('check_done', good, total))
        finally:
            self.busy = False
            self.q.put(('phase', 'idle'))

    def cancel_all(self):
        self.cancel.set()


# ---------------------------------------------------------------- GUI
class App(tk.Tk):
    def __init__(self, autostart=False, autoconnect=False):
        super().__init__()
        self.autostart = autostart
        self.autoconnect = autoconnect
        self.title('VPN — бесплатный прокси')
        self.configure(bg=BG)
        w, h = 980, 650
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f'{min(w, sw - 40)}x{min(h, sh - 90)}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2 - 24)}')
        self.minsize(860, 560)
        self.q = queue.Queue()
        self.core = VpnCore(self.q)
        self.connecting = False
        self.checking = False
        self.geo = ''
        self.tree_items = {}
        self._setup_style()
        self._build()
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self.after(100, self._poll)
        self.after(80, self._dark_titlebar)
        self._restore_state_async()
        if autoconnect:
            self.after(900, self._auto_connect)

    def _dark_titlebar(self):
        try:
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            val = ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(val), 4)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 19, ctypes.byref(val), 4)
        except Exception:
            pass

    # ---------- стили
    def _setup_style(self):
        st = ttk.Style(self)
        try:
            st.theme_use('clam')
        except Exception:
            pass
        st.configure('VPN.Treeview', background=CARD, fieldbackground=CARD, foreground=FG, rowheight=32,
                     borderwidth=0, font=('Segoe UI', 10))
        st.configure('VPN.Treeview.Heading', background=CARD2, foreground=MUTED, relief='flat',
                     font=('Segoe UI', 9, 'bold'), padding=(6, 8))
        st.map('VPN.Treeview', background=[('selected', '#2c3a57')], foreground=[('selected', FG)])
        st.map('VPN.Treeview.Heading', background=[('active', '#2e3345')])
        st.configure('VPN.Vertical.TScrollbar', background=CARD2, troughcolor=CARD, borderwidth=0,
                     arrowcolor=MUTED, bordercolor=CARD)
        st.layout('VPN.Treeview', [('VPN.Treeview.treearea', {'sticky': 'nswe'})])

    # ---------- сборка интерфейса
    def _build(self):
        # ---- шапка
        head = tk.Frame(self, bg=BG)
        head.pack(fill='x', padx=26, pady=(22, 10))
        left = tk.Frame(head, bg=BG)
        left.pack(side='left')
        tk.Label(left, text='VPN', font=('Segoe UI', 24, 'bold'), bg=BG, fg=FG).pack(side='left')
        tk.Label(left, text='  бесплатный прокси без лимита трафика', font=('Segoe UI', 11), bg=BG,
                 fg=MUTED).pack(side='left', pady=(10, 0))
        self.pill = tk.Label(head, text='  ОТКЛЮЧЕНО  ', font=('Segoe UI', 9, 'bold'), bg=CARD2, fg=MUTED,
                             padx=8, pady=5)
        self.pill.pack(side='right', pady=(8, 0))

        # ---- карточка состояния
        card = tk.Frame(self, bg=CARD, highlightthickness=1, highlightbackground='#2a2f3d')
        card.pack(fill='x', padx=26, pady=(6, 12))
        inner = tk.Frame(card, bg=CARD)
        inner.pack(fill='x', padx=22, pady=18)

        self.btn_toggle = tk.Button(inner, text='Подключиться', font=('Segoe UI', 12, 'bold'),
                                    bg=ACCENT, fg='white', activebackground='#3b7be6', activeforeground='white',
                                    relief='flat', bd=0, padx=26, pady=11, cursor='hand2', width=17,
                                    command=self._on_toggle)
        self.btn_toggle.pack(side='left')

        info = tk.Frame(inner, bg=CARD)
        info.pack(side='left', padx=(20, 0), fill='x', expand=True)
        self.lbl_status = tk.Label(info, text='VPN выключен — трафик идёт напрямую', font=('Segoe UI', 11, 'bold'),
                                   bg=CARD, fg=FG, anchor='w')
        self.lbl_status.pack(fill='x')
        self.lbl_hint = tk.Label(info, text='Нажмите «Подключиться»: программа сама найдёт рабочий узел и включит системный прокси.',
                                 font=('Segoe UI', 9), bg=CARD, fg=MUTED, anchor='w', justify='left', wraplength=560)
        self.lbl_hint.pack(fill='x', pady=(4, 0))

        # ---- панель действий
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill='x', padx=26, pady=(0, 8))
        tk.Label(bar, text='Узлы', font=('Segoe UI', 13, 'bold'), bg=BG, fg=FG).pack(side='left')
        self.lbl_progress = tk.Label(bar, text='', font=('Segoe UI', 9), bg=BG, fg=MUTED)
        self.lbl_progress.pack(side='left', padx=(12, 0), pady=(3, 0))
        self.btn_check = tk.Button(bar, text='Проверить все узлы', font=('Segoe UI', 9, 'bold'), bg=CARD2,
                                   fg=FG, activebackground='#333949', activeforeground=FG, relief='flat', bd=0,
                                   padx=14, pady=6, cursor='hand2', command=self._on_check)
        self.btn_check.pack(side='right')
        self.btn_selected = tk.Button(bar, text='Подключиться к выбранному', font=('Segoe UI', 9, 'bold'),
                                      bg=CARD2, fg=FG, activebackground='#333949', activeforeground=FG, relief='flat',
                                      bd=0, padx=14, pady=6, cursor='hand2', command=self._on_connect_selected)
        self.btn_selected.pack(side='right', padx=(0, 8))

        # ---- подвал
        foot = tk.Frame(self, bg=BG)
        foot.pack(side='bottom', fill='x', padx=26, pady=(6, 10))
        tk.Label(foot, text='Системный прокси: 127.0.0.1:10809 (HTTP) / 10808 (SOCKS)   •   '
                            'Закрытие окна не выключает VPN',
                 font=('Segoe UI', 8), bg=BG, fg=MUTED).pack(side='left')

        # ---- журнал
        logf = tk.Frame(self, bg=CARD, highlightthickness=1, highlightbackground='#2a2f3d')
        logf.pack(side='bottom', fill='x', padx=26, pady=(0, 2))
        self.txt_log = tk.Text(logf, height=4, bg=CARD, fg='#b9c0cf', insertbackground=FG, relief='flat',
                               font=('Consolas', 9), wrap='word', bd=0, padx=12, pady=8, state='disabled')
        self.txt_log.pack(fill='x')

        # ---- таблица узлов
        wrap = tk.Frame(self, bg=CARD, highlightthickness=1, highlightbackground='#2a2f3d')
        wrap.pack(fill='both', expand=True, padx=26, pady=(0, 10))
        cols = ('n', 'title', 'kind', 'host', 'lat', 'status')
        self.tree = ttk.Treeview(wrap, columns=cols, show='headings', style='VPN.Treeview', selectmode='browse')
        heads = {'n': ('№', 42, 'center'), 'title': ('Узел', 240, 'w'), 'kind': ('Тип', 96, 'w'),
                 'host': ('Сервер', 200, 'w'), 'lat': ('Задержка', 90, 'center'), 'status': ('Статус', 190, 'w')}
        for c, (txt, w, anc) in heads.items():
            self.tree.heading(c, text=txt, anchor=anc)
            self.tree.column(c, width=w, anchor=anc, stretch=(c in ('title', 'host', 'status')))
        vsb = ttk.Scrollbar(wrap, orient='vertical', command=self.tree.yview, style='VPN.Vertical.TScrollbar')
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side='left', fill='both', expand=True, padx=(2, 0), pady=2)
        vsb.pack(side='right', fill='y', padx=(0, 2), pady=2)
        self.tree.bind('<<TreeviewSelect>>', self._on_select)
        self.tree.bind('<Double-1>', self._on_double)
        for node in self.core.nodes:
            iid = str(node['n'])
            row_state = 'не проверялся'
            lat = '—'
            if node.get('yt', '').startswith('200/'):
                try:
                    yt_bytes = int(node['yt'].split('/')[1])
                except Exception:
                    yt_bytes = 0
                if yt_bytes >= 300000:
                    row_state = 'работал'
            self.tree.insert('', 'end', iid=iid, values=(node['n'], node['title'], KIND_NAME.get(node['kind'], node['kind']),
                                                         f"{node['host']}:{node['port']}", lat, row_state),
                             tags=(node['kind'],))
            self.tree.tag_configure(node['kind'], foreground=FG)
            self.tree_items[iid] = node

    # ---------- вспомогательное
    def _log(self, msg):
        t = time.strftime('%H:%M:%S')
        self.txt_log.configure(state='normal')
        self.txt_log.insert('end', f'[{t}] {msg}\n')
        self.txt_log.see('end')
        self.txt_log.configure(state='disabled')

    def _set_pill(self, text, fg, bg):
        self.pill.configure(text=f'  {text}  ', fg=fg, bg=bg)

    def _set_busy(self, busy):
        state = 'disabled' if busy else 'normal'
        self.btn_check.configure(state=state)
        sel = self.tree.selection()
        self.btn_selected.configure(state='normal' if (not busy and sel) else 'disabled')

    def _on_select(self, _evt=None):
        sel = self.tree.selection()
        busy = self.connecting or self.checking
        self.btn_selected.configure(state='normal' if (sel and not busy) else 'disabled')

    def _on_double(self, _evt=None):
        sel = self.tree.selection()
        if sel and not self.connecting and not self.checking:
            self._connect_to([self.tree_items[sel[0]]])

    # ---------- действия пользователя
    def _on_toggle(self):
        if self.connecting:
            self.core.cancel_all()
            self.lbl_hint.configure(text='Отмена…')
            return
        if self.checking:
            self.core.cancel_all()
            self.lbl_hint.configure(text='Останавливаю проверку…')
            return
        if self.core.connected:
            self.core.start_disconnect()
            return
        self._connect_to(self.core.nodes)

    def _on_connect_selected(self):
        sel = self.tree.selection()
        if not sel or self.connecting or self.checking:
            return
        node = self.tree_items[sel[0]]
        rest = [n for n in self.core.nodes if n['n'] != node['n']]
        if self.core.connected:
            self.lbl_hint.configure(text=f"Переключаюсь на {node['title']}…")
            self._pending_nodes = [node] + rest
            self.core.start_disconnect()
        else:
            self._connect_to([node] + rest)

    def _on_check(self):
        if self.connecting:
            return
        if self.core.connected and not messagebox.askokcancel(
                'Проверка узлов', 'Для проверки текущее подключение будет разорвано.\nПродолжить?', parent=self):
            return
        self.checking = True
        self._set_busy(True)
        self.btn_toggle.configure(text='Остановить', bg='#3a4052', activebackground='#474e63')
        self._set_pill('ПРОВЕРКА…', '#1a1d25', AMBER)
        self.lbl_status.configure(text='Идёт проверка узлов…')
        self.btn_toggle.configure(state='normal')
        self.core.cancel.clear()
        self.core.start_check()

    def _connect_to(self, nodes):
        if self.connecting or self.checking:
            return
        self.connecting = True
        self._set_busy(True)
        self.btn_toggle.configure(text='Отмена', bg='#3a4052', activebackground='#474e63', state='normal')
        self._set_pill('ПОДКЛЮЧЕНИЕ…', '#1a1d25', AMBER)
        self.lbl_status.configure(text='Ищу рабочий узел…')
        self.lbl_hint.configure(text='Проверяю узлы по очереди: Google, затем YouTube.')
        self.core.start_connect(nodes)

    # ---------- восстановление состояния при старте
    def _restore_state_async(self):
        def worker():
            pid = tracked_pid()
            if pid and proxy_enabled():
                node = None
                try:
                    with open(STATE_FILE, 'r', encoding='utf-8') as f:
                        node = json.load(f)
                except Exception:
                    pass
                if node:
                    self.q.put(('restored', node))
        threading.Thread(target=worker, daemon=True).start()

    def _auto_connect(self):
        if self.autostart:
            self.iconify()
        if self.core.connected or self.connecting or self.checking:
            return
        self._connect_to(self.core.nodes)

    # ---------- обработка событий из потоков
    def _poll(self):
        try:
            while True:
                ev = self.q.get_nowait()
                try:
                    self._handle(ev)
                except Exception:
                    import traceback
                    traceback.print_exc()
        except queue.Empty:
            pass
        self.after(120, self._poll)

    def _handle(self, ev):
        typ = ev[0]
        if typ == 'log':
            self._log(ev[1])
        elif typ == 'hint':
            self.lbl_hint.configure(text=ev[1])
        elif typ == 'node_state':
            iid = str(ev[1])
            if self.tree.exists(iid):
                vals = list(self.tree.item(iid, 'values'))
                vals[5] = ev[2]
                self.tree.item(iid, values=vals)
                if ev[2] == 'активен':
                    self.tree.selection_set(iid)
                    self.tree.see(iid)
        elif typ == 'check_progress':
            self.lbl_progress.configure(text=f'проверено {ev[1]} из {ev[2]}')
        elif typ == 'node_result':
            _, n, status, score, lat = ev
            iid = str(n)
            vals = list(self.tree.item(iid, 'values'))
            vals[4] = lat
            vals[5] = status
            self.tree.item(iid, values=vals)
        elif typ == 'check_done':
            good, total = ev[1], ev[2]
            self.checking = False
            self.btn_toggle.configure(text='Подключиться', bg=ACCENT, activebackground='#3b7be6')
            self._set_busy(False)
            self._set_pill('ОТКЛЮЧЕНО', MUTED, CARD2)
            self.lbl_status.configure(text='VPN выключен — трафик идёт напрямую')
            if good:
                self.lbl_hint.configure(text=f'Рабочих узлов: {good} из {total}. Нажмите «Подключиться» — выберу лучший.')
            else:
                self.lbl_hint.configure(text='Рабочих узлов не найдено. Попробуйте позже.')
            self.lbl_progress.configure(text='')
        elif typ == 'connected':
            node = ev[1]
            self.connecting = False
            self._set_busy(False)
            self.btn_toggle.configure(text='Отключиться', bg=RED, activebackground='#d94b48', state='normal')
            self._set_pill('ПОДКЛЮЧЕНО', '#0b2a1d', GREEN)
            self.lbl_status.configure(text=f"Подключено: {node['title']}")
            self.lbl_hint.configure(text='Трафик браузеров и Discord идёт через защищённый канал. Для банковских сайтов VPN лучше выключить.')
            self.geo = ''
            threading.Thread(target=self._update_geo, args=(node,), daemon=True).start()
        elif typ == 'geo':
            node, ip, loc = ev[1], ev[2], ev[3]
            if self.core.connected and self.core.node and self.core.node['n'] == node['n']:
                if ip:
                    self.lbl_status.configure(text=f"Подключено: {node['title']}  •  IP {ip} ({loc})")
                else:
                    self.lbl_status.configure(text=f"Подключено: {node['title']}")
        elif typ == 'disconnected':
            self.connecting = False
            for iid in self.tree_items:
                vals = list(self.tree.item(iid, 'values'))
                if vals[5] == 'активен':
                    vals[5] = 'проверка…' if self.checking else 'не активен'
                    self.tree.item(iid, values=vals)
            if self.checking:
                return
            pending = getattr(self, '_pending_nodes', None)
            if pending:
                self._pending_nodes = None
                self.after(250, lambda: self._connect_to(pending))
                return
            self._set_busy(False)
            self.btn_toggle.configure(text='Подключиться', bg=ACCENT, activebackground='#3b7be6', state='normal')
            self._set_pill('ОТКЛЮЧЕНО', MUTED, CARD2)
            self.lbl_status.configure(text='VPN выключен — трафик идёт напрямую')
            self.lbl_hint.configure(text=ev[1] if len(ev) > 1 and ev[1] else 'Нажмите «Подключиться» — программа сама найдёт рабочий узел.')
        elif typ == 'phase':
            if ev[1] == 'idle':
                self.checking = False
                if not self.core.busy:
                    self._set_busy(False)
        elif typ == 'restored':
            node = ev[1]
            self.core.connected = True
            self.core.node = node
            iid = str(node['n'])
            if self.tree.exists(iid):
                vals = list(self.tree.item(iid, 'values'))
                vals[5] = 'активен'
                self.tree.item(iid, values=vals)
                self.tree.selection_set(iid)
            self.btn_toggle.configure(text='Отключиться', bg=RED, activebackground='#d94b48')
            self._set_pill('ПОДКЛЮЧЕНО', '#0b2a1d', GREEN)
            self.lbl_status.configure(text=f"Подключено: {node['title']}")
            self.lbl_hint.configure(text='Трафик браузеров и Discord идёт через защищённый канал. Для банковских сайтов VPN лучше выключить.')
            self._log(f"VPN уже работает: {node['title']}")
            threading.Thread(target=self._update_geo, args=(node,), daemon=True).start()

    def _update_geo(self, node):
        ip, loc = read_trace()
        self.q.put(('geo', node, ip, loc))

    # ---------- закрытие окна
    def _on_close(self):
        if self.connecting or self.checking:
            self.core.cancel_all()
        if self.core.connected:
            ans = messagebox.askyesnocancel(
                'Закрыть окно?', 'VPN сейчас включён.\n\nДа — закрыть окно, VPN останется работать.\n'
                'Нет — выключить VPN и закрыть.\nОтмена — вернуться в окно.', parent=self)
            if ans is None:
                return
            if ans is False:
                self.core.start_disconnect()
                self.after(1200, self.destroy)
                return
        self.destroy()


def main():
    # pythonw не имеет консоли: любые ошибки и трейсбеки пишем в logs\gui.err.log
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        errf = open(os.path.join(LOG_DIR, 'gui.err.log'), 'a', encoding='utf-8', buffering=1)
        if sys.stdout is None:
            sys.stdout = errf
        if sys.stderr is None:
            sys.stderr = errf
    except Exception:
        pass
    autostart = '--autostart' in sys.argv
    autoconnect = autostart or '--connect' in sys.argv
    app = App(autostart=autostart, autoconnect=autoconnect)
    app.mainloop()


if __name__ == '__main__':
    main()
