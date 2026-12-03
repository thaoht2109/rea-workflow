#!/usr/bin/env python3
# Đọc "bảng chương trình" do static/ghidra/ExportIndex.java xuất sau một lượt Ghidra (flow.py index) và trả lời "ai gọi X" cho cả hàm không tên.
# Phần phân tích (chia hàm, giải đích lời gọi) là của Ghidra; file này chỉ tra bảng và in mỗi dòng một bản ghi để fact trỏ #L và recompute đếm lại.
#   python3 -I gindex.py INDEX [TÊN|0xĐỊACHỈ ...]
import re, sys, collections

LIBC = ('execve', 'execv', 'execvp', 'execl', 'execlp', 'execle', 'system', 'popen', 'posix_spawn', 'fork', 'vfork', 'daemon', 'ptrace', 'dlopen', 'mprotect', 'memfd_create',
        'socket', 'connect', 'bind', 'listen', 'accept', 'send', 'sendto', 'sendmsg', 'recv', 'recvfrom', 'recvmsg', 'getaddrinfo', 'gethostbyname',
        'kill', 'unlink', 'rename', 'chmod', 'chown', 'setuid', 'setgid', 'chroot', 'mount', 'reboot', 'prctl', 'shm_open', 'inotify_init')
WINAPI = ('CreateProcessA', 'CreateProcessW', 'WinExec', 'ShellExecuteA', 'ShellExecuteW', 'ShellExecuteExW', 'CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx', 'VirtualProtect',
          'LoadLibraryA', 'LoadLibraryW', 'GetProcAddress', 'InternetOpenA', 'InternetOpenW', 'InternetConnectA', 'InternetConnectW', 'HttpSendRequestA', 'HttpSendRequestW', 'WinHttpOpen',
          'WinHttpConnect', 'WSAStartup', 'socket', 'connect', 'send', 'recv', 'URLDownloadToFileA', 'URLDownloadToFileW', 'RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA', 'RegCreateKeyExW',
          'CreateServiceA', 'CreateServiceW', 'CreateFileA', 'CreateFileW', 'DeleteFileA', 'DeleteFileW', 'IsDebuggerPresent')
GO = ('os/exec.Command', 'os/exec.(*Cmd).Start', 'os/exec.(*Cmd).Run', 'os.StartProcess', 'syscall.Exec', 'syscall.ForkExec', 'syscall.StartProcess', 'syscall.Kill',
      'syscall.PtraceAttach', 'plugin.Open', 'net.Dial', 'net.DialTimeout', 'net.(*Dialer).DialContext', 'net.Listen', 'net/http.(*Client).do', 'net/http.(*Client).Get',
      'net/http.NewRequestWithContext', 'net/http.ListenAndServe', 'crypto/tls.Dial', 'os.WriteFile', 'os.Remove', 'os.Rename', 'os.Chmod', 'os.Symlink', 'syscall.Mount', 'syscall.Reboot')

def default_set(X):
    """Bộ tên mặc định theo loại binary: PE dùng tên WinAPI, binary Go (có hàm runtime.*) dùng tên Go (kèm libc nếu có), còn lại libc."""
    if 'định_dạng=Portable_Executable' in X['head'][0].replace('định dạng', 'định_dạng'): return WINAPI, 'WinAPI'
    if any(v[2].startswith('runtime.') for v in X['F'].values()): return GO + LIBC, 'Go và libc'
    return LIBC, 'libc'

def _norm(n):
    """Tên so khớp: bỏ gạch dưới đầu và tiền tố nội bộ của libc (__libc_connect, __GI_connect, __connect -> connect)."""
    n = n.lstrip('_')
    for p in ('libc_', 'GI_'):
        if n.startswith(p): n = n[len(p):]
    return n.lstrip('_')

_BRK = re.compile('[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]')   # ký tự mà str.splitlines() coi là ngắt dòng (trừ \\n) và ký tự điều khiển khác (giữ \\t: ngăn cột)
def clean(text):
    """Bảng trước khi ghi thành evidence: ký tự điều khiển/ngắt dòng Unicode lọt vào (bảng do bản ExportIndex cũ xuất, hoặc tên lạ) đổi thành \\uXXXX.
    Biên dòng của bảng CHỈ là \\n; evidence không còn ký tự nào làm các công cụ đếm dòng bằng splitlines() lệch #L."""
    return _BRK.sub(lambda m: '\\u%04x' % ord(m.group()), text.replace('\r\n', '\n'))
def lines(text):
    """Các dòng của bảng, tách CHỈ ở \\n (không dùng splitlines: nó tách cả ở U+0085, U+2028, U+2029 nằm trong một chuỗi của mẫu)."""
    L = text.split('\n')
    return L[:-1] if L and L[-1] == '' else L

def parse(text):
    """-> dict(head, F{đầu: (cuối, byte, tên, nguồn, loại)}, C[(nơi gọi, hàm gọi, tên gọi, đích, tên đích, kiểu)], U[...], S[...]). Dòng hỏng thì báo lỗi, không đoán."""
    L = lines(text)
    if not L or not L[0].startswith('# index '): raise ValueError('không phải bảng do flow.py index sinh (thiếu dòng đầu "# index ")')
    X = dict(head=[l for l in L if l.startswith('#')], F={}, C=[], U=[], S=[]); n = dict(F=7, C=7, U=5, S=6)
    for k, l in enumerate(L, 1):
        if not l or l.startswith('#'): continue
        p = l.split('\t')
        if p[0] not in n or len(p) != n[p[0]]: raise ValueError(f'dòng {k} của bảng sai dạng: {l[:60]!r}')
        try:
            if p[0] == 'F': X['F'][int(p[1], 16)] = (int(p[2], 16), int(p[3]), p[4], p[5], p[6])
            elif p[0] == 'C': X['C'].append((int(p[1], 16), int(p[2], 16), p[3], p[4], p[5], p[6]))
            elif p[0] == 'U': X['U'].append((int(p[1], 16), int(p[2], 16), p[3], p[4]))
            else: X['S'].append((int(p[1], 16), p[2], int(p[3], 16), p[4], p[5]))
        except ValueError: raise ValueError(f'dòng {k} của bảng có địa chỉ không đọc được: {l[:60]!r}')
    m = re.search(r'hàm=(\d+) \(không tên=(\d+)\) cạnh gọi=(\d+) gián tiếp CHƯA giải=(\d+)', L[0])
    if not m or (int(m.group(1)), int(m.group(3)), int(m.group(4))) != (len(X['F']), len(X['C']), len(X['U'])):
        raise ValueError('bảng bị cắt hoặc bị sửa: số dòng F/C/U không khớp dòng đầu (chạy lại flow.py index)')
    return X

def merge(text, edges, label):
    """Bổ sung cạnh gọi do nguồn khác giải được vào bảng: edges = [(nơi gọi, đầu hàm gọi, đích)], label = tên nguồn ghi ở cột kiểu (vd 'pic').
    Chỉ nhận cạnh mà nơi gọi chưa có dòng C, hàm gọi và đích đều là ĐẦU một hàm trong bảng (không đoán đích lạ). Dòng U của đúng nơi gọi đó được thay tại chỗ
    bằng dòng C (số dòng của bảng không đổi, #L của fact cũ không lệch); cạnh không có dòng U thì nối vào cuối. Trả (bảng mới, số cạnh thêm)."""
    X = parse(text); F = X['F']; have = {c[0] for c in X['C']}; L = lines(text); add = {}
    for site, fa, tgt in sorted(set(edges)):
        if site in have or site in add or fa not in F or tgt not in F or containing(X, site) != fa: continue   # nơi gọi phải thuộc đúng hàm gọi (hàm có thân không liền mạch không được nhận nơi gọi của hàm nằm lọt bên trong)
        add[site] = '\t'.join(('C', hex(site), hex(fa), F[fa][2], hex(tgt), F[tgt][2], label))
    if not add: return text, 0
    left = dict(add); nu = 0
    for k, l in enumerate(L):
        if l.startswith('U\t'):
            s_ = int(l.split('\t')[1], 16)
            if s_ in left: L[k] = left.pop(s_); nu += 1
    L += [left[s_] for s_ in sorted(left)]
    m = re.search(r'cạnh gọi=(\d+) gián tiếp CHƯA giải=(\d+)', L[0])
    L[0] = L[0][:m.start()] + f'cạnh gọi={int(m.group(1)) + len(add)} gián tiếp CHƯA giải={int(m.group(2)) - nu}' + L[0][m.end():] + f' | bổ sung {label}=+{len(add)} cạnh (trong đó {nu} thay dòng U)'
    out = '\n'.join(L) + '\n'; parse(out)
    return out, len(add)

KIND = {'tail': ' (nhảy đuôi)', 'pic': ' (đích do static/mipspic giải qua GOT, không phải Ghidra)', 'xref': ' (lời gọi trực tiếp do static/xref đọc được, Ghidra không ghi)'}

def containing(X, a):
    """Đầu hàm chứa địa chỉ a, hoặc None. Thân hàm Ghidra có thể không liền mạch nên khoảng [đầu, cuối) của hàm A có thể bao cả hàm B nằm sau đầu A:
    chọn hàm có ĐẦU LỚN NHẤT trong các hàm chứa a (hàm trong cùng), không lấy hàm đầu tiên theo thứ tự bảng."""
    hit = [s for s, (e, *_r) in X['F'].items() if s <= a < e]
    return max(hit) if hit else None

def ranges(X):
    """[(đầu, cuối)] của các hàm thật để nguồn khác (xref MIPS PIC) duyệt: cuối bị cắt ở đầu của hàm kế tiếp, để hai khoảng không chồng nhau."""
    S = sorted(X['F']); nxt = dict(zip(S, S[1:]))
    return [(s, min(X['F'][s][0], nxt.get(s, X['F'][s][0]))) for s in S if X['F'][s][4] == 'func']

def report(text, queries=(), name='?'):
    X = parse(text); F, C = X['F'], X['C']
    by_t = collections.defaultdict(list)   # tên đích (đã chuẩn hóa) -> cạnh gọi; đích theo địa chỉ -> cạnh gọi
    by_a = collections.defaultdict(list)
    for e in C:
        by_t[_norm(e[4])].append(e)
        try: by_a[int(e[3], 16)].append(e)
        except ValueError: pass
    L = [f'# index-xref {name}: tra từ bảng một lượt Ghidra; ' + X['head'][0][2:].split(': ', 1)[-1]] + X['head'][1:]
    dset, dname = default_set(X); qs = list(queries) or list(dset); default = not queries
    if default: L.append(f'# bộ tên mặc định: {dname}')
    missing, hitfn = [], collections.defaultdict(list)
    for q in qs:
        if re.fullmatch(r'0x[0-9a-fA-F]+', q):   # theo địa chỉ: hàm chứa địa chỉ đó, kèm hồ sơ ngắn (ranh giới, nơi gọi, hàm nó gọi, chuỗi)
            s = containing(X, int(q, 16))
            if s is None: L.append(f'## {q}: không nằm trong hàm nào Ghidra nhận ra'); continue
            e_, sz, nm_, src, kind = F[s]; cs = sorted(by_a.get(s, []))
            L.append(f'## {nm_} @{s:#x}-{e_:#x} ({sz} byte, tên {"tự đặt, hàm không tên" if src == "auto" else "từ symbol"}): {len(cs)} nơi gọi từ {len({x[1] for x in cs})} hàm')
            L += [f'CALL {nm_} <- {x[2]} @{x[0]:#x}' + KIND.get(x[5], '') for x in cs]
            L += [f'CALLEE {nm_} -> {x[4]} @{x[0]:#x}' for x in sorted(C) if x[1] == s]
            L += [f'UNRESOLVED {nm_} @{x[0]:#x} {x[3]}' for x in sorted(X['U']) if x[1] == s]
            L += [f'STR {nm_} @{x[2]:#x} {x[4]}' for x in sorted(X['S']) if x[0] == s]
            continue
        cs = sorted(by_t.get(_norm(q), []))
        known = any(_norm(v[2]) == _norm(q) for v in F.values())
        if not cs and not known: missing.append(q); continue
        if not cs and default: continue   # bộ mặc định: hàm có trong binary (liên kết tĩnh) nhưng không ai gọi thì gom ở dòng cuối, không in từng mục
        L.append(f'## {q}: {len(cs)} nơi gọi từ {len({x[1] for x in cs})} hàm')
        for x in cs:
            L.append(f'CALL {q} <- {x[2]} @{x[0]:#x}' + KIND.get(x[5], '')); hitfn[(x[1], x[2])].append(q)
    if hitfn:
        L.append(f'## tổng: {len(hitfn)} hàm gọi ít nhất một hàm trong truy vấn')
        L += [f"FUNC {n_} @{a:#x}{' (không tên)' if F.get(a, (0, 0, '', '', ''))[3] == 'auto' else ''}: {', '.join(dict.fromkeys(v))}" for (a, n_), v in sorted(hitfn.items())]
    if default:
        idle = [q for q in qs if q not in missing and not by_t.get(_norm(q))]
        L.append('## có trong binary nhưng không thấy nơi gọi đã giải: ' + (', '.join(idle) if idle else '(không)'))
    L.append('## không có hàm tên: ' + (', '.join(missing) if missing else '(không)'))
    return '\n'.join(L) + '\n'

if __name__ == '__main__':
    try: print(report(open(sys.argv[1], encoding='utf-8').read(), sys.argv[2:], sys.argv[1]), end='')
    except (ValueError, OSError) as e: raise SystemExit(str(e))
