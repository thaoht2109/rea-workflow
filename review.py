#!/usr/bin/env python3
# Cổng phản biện facts.jsonl và điểm dừng sớm (FLOW.md §3b). Không bao giờ chạy mẫu.
#   review.py review CASE [--llm]     lớp 1 (máy) [+ lớp 2: reviewer.py, mọi LLM: claude/codex/gemini/copilot/cursor/api/cmd/manual]; tối đa 2 lần review; mã 4 = chờ manual
#   review.py review-loop CASE        review -> sửa lại fact lỗi (phiên phân tích) -> review lần 2, tự động, dừng nếu vẫn FAIL
#   review.py gate CASE               mã thoát 0 khi review PASS khớp hash facts.jsonl hiện tại (hoặc có OVERRIDE khớp)
#   review.py next CASE [--accept C4=lý do]...     DONE khi checklist đủ và cổng đạt: có thể báo cáo và đóng, không cần VM
#   review.py --selftest
import sys, os, re, json, shlex, hashlib, tempfile, subprocess, datetime, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import case as C, reacfg as CFG

MAX_ROUNDS = 2
NO_TOOL = ('api', 'cmd')   # backend tự chạy được phiên sửa fact qua reviewer.analyst (không shell, không ghi file)
GATING = set(C.IOC_KINDS) | {'persistence', 'inject', 'entry', 'container', 'payload_fmt', 'relation', 'verdict', 'env'}   # fact sai ở đây làm sai IOC/kết luận/tham số VM -> high
HARD_CHECKS = {'verdict_value', 'env_value', 'lookup_content', 'evidence_exists', 'evidence_line', 'src_vs_evidence', 'hash_recompute',
               'value_in_evidence', 'value_vs_evidence', 'source', 'recompute', 'tool_selfcheck', 'tool_stale', 'tool_coverage', 'tool_mutation', 'tool_kat'}   # mâu thuẫn bằng chứng -> high, bất kể kind
HERE = os.path.dirname(os.path.abspath(__file__))
DIR = lambda c: os.path.join(c, 'work', 'review')

def sha_file(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()
def facts_sha(c): return sha_file(os.path.join(c, 'facts.jsonl'))
def now(): return datetime.datetime.now().isoformat(timespec='seconds')

# ---------- lớp 1: kiểm tra máy ----------
def work_hashes(c):
    return {sha_file(p) for p in C.work_files(c)}

def sample_hashes(c):
    """sha256 mọi file thường trong work/sample (đệ quy, kể cả mẫu dạng thư mục; bỏ symlink, không giới hạn kích thước): kiểm mẫu không bị đổi."""
    return {p: sha_file(p) for p in C.work_files(c, ('sample',), limit=1 << 62)}

def mech(c):
    cur, items, hs = C.load(c), [], None
    F = list(cur.values())
    unused = ' '.join(f['value'] for f in F if f['kind'] == 'api_unused' and f['status'] != 'retracted')
    for f in F:
        if f['status'] == 'retracted': continue
        i, k = f['id'], f['kind']
        def bad(v, check, problem, redo, where=None):
            items.append(dict(id=i, verdict=v, severity=severity(k, v, check), check=check, claim=f['value'][:160],
                              problem=problem, where=where or f['evidence'], redo=redo, layer='mech'))
        rel, full = C.ev_path(c, f['evidence'])
        if not os.path.isfile(full): bad('fail', 'evidence_exists', 'file evidence không tồn tại', 'chép bằng chứng vào report/evidence/'); continue
        if C.ev_has_link(c, rel): bad('fail', 'evidence_exists', 'evidence nằm trong/là symlink (phiên phản biện bỏ link khi chép workspace)', 'chép nội dung thật vào report/evidence/'); continue
        txt = open(full, encoding='utf-8', errors='replace').read()
        m = re.search(r'#L(\d+)$', f['evidence'])
        if m:   # #L neo theo nội dung (ev_line): dòng đã dời thì báo weak kèm vị trí mới, mất hẳn và ngoài phạm vi mới fail
            ln = int(m.group(1)); L = txt.splitlines(); mv = C._relocate(L, ln, f.get('ev_line'))
            if mv is None and not 1 <= ln <= len(L): bad('fail', 'evidence_line', f'dòng {ln} vượt quá file ({len(L)} dòng)', 'trỏ đúng dòng chứa bằng chứng')
            elif mv is None: bad('weak', 'evidence_moved', f'nội dung dòng {ln} đã đổi so với lúc ghi fact, không tìm lại được dòng cũ', 'kiểm lại bằng chứng, ghi fact mới (supersedes) trỏ đúng dòng')
            elif mv != ln: bad('weak', 'evidence_moved', f'dòng bằng chứng đã dời từ #L{ln} sang #L{mv} (evidence bị sửa sau khi ghi fact)', f'ghi fact mới (supersedes) trỏ #L{mv}')
        for p, r in C.recompute(c, f): bad('fail', 'recompute', p, r)   # con số đếm lại được: máy kiểm, không cần LLM
        base = os.path.basename(rel)
        sv = C.src_evidence_issue(f['src'], base)   # cùng một luật với lint khi ghi (case.py)
        if sv: bad('fail', 'src_vs_evidence', *sv)
        li = C.lookup_issue(base, full)   # cùng luật với lint khi ghi
        if li: bad('fail', 'lookup_content', *li)
        for ck, pb, rd in C.adhoc.issues(c, f, rel, txt): bad('fail', ck, pb, rd)   # cùng luật với lint khi ghi
        for ck, pb, rd in C.adhoc.notes(c, f, rel, txt): bad('weak', ck, pb, rd)    # công cụ chạy ngoài vỏ không mạng: nhắc, không chặn
        if k == 'verdict' and not C.VERDICT_RX.match(f['value'].strip()):   # cùng luật với lint khi ghi
            bad('fail', 'verdict_value', 'verdict phải là malicious|suspicious|nofind|benign: lý do', "ghi fact mới value='<khóa>: lý do' (supersedes)")
        ei = C.env_issue(f)   # cùng luật với lint khi ghi
        if ei: bad('fail', 'env_value', *ei)
        n = txt.replace('\\\\', '\\').lower()
        if k in ('hash', 'payload_hash'):
            hx = re.findall(r'\b[0-9a-f]{64}\b', f['value'])
            hs = hs if hs is not None else work_hashes(c)
            for h in hx:
                if h not in n and h not in hs: bad('fail', 'hash_recompute', f'sha256 {h[:12]}… không có trong evidence và không khớp file nào trong work/sample|extract', 'tính lại sha256 từ file gốc')
        else:   # cùng hàm với lint khi ghi (case.literal_issue): token, _normnum, evidence nhị phân chỉ nhắc
            L = txt.splitlines(); sc, an = C.ev_scope(L, f); vi = C.literal_issue(f, full, sc, an)
            if vi and vi[0] == 'warn' and k in GATING: vi = ('fail',) + vi[1:]   # evidence nhị phân không ghi sha256: với nhóm IOC/kết luận vẫn chặn như trước, kind khác chỉ nhắc
            if vi and vi[0] == 'fail' and an and not C.literal_issue(f, full, C.ev_scope(L, dict(f, evidence=rel))[0], None):
                vi = ('warn', f'giá trị có trong file evidence nhưng không nằm trong ±{C.WINDOW} dòng quanh #L{an}', 'ghi fact mới (supersedes) trỏ #L đúng dòng chứa giá trị')   # trỏ lệch dòng: nhắc, không chặn; không có ở đâu trong file mới là mâu thuẫn bằng chứng
            if vi: bad('weak' if vi[0] == 'warn' else 'fail', 'value_in_evidence', *vi[1:])
            em = C.env_missing(f, sc)   # fact env: TỪNG chuỗi lấy từ mẫu phải có nguyên văn; có trong file nhưng lệch #L thì nhắc, không có ở đâu thì chặn
            if em:
                em2 = C.env_missing(f, C.ev_scope(L, dict(f, evidence=rel))[0]) if an else em
                if em2: bad('fail', 'value_in_evidence', f'fact env: {len(em2)} chuỗi không có nguyên văn trong file evidence: ' + ', '.join(repr(x)[:40] for x in em2[:4]), 'chép đoạn chứa đúng từng giá trị vào evidence, hoặc bỏ giá trị không có căn cứ (fact mới có supersedes)')
                else: bad('weak', 'value_in_evidence', f'fact env: {len(em)} chuỗi có trong file evidence nhưng không nằm trong ±{C.WINDOW} dòng quanh #L{an}', 'ghi fact mới (supersedes) trỏ #L đúng đoạn chứa các giá trị')
        if f['status'] == 'active' and re.search(r'\b(chưa|có thể|nghi)\b', f['note'], re.I):
            bad('weak', 'status_vs_note', 'status active nhưng note còn nghi ngờ', 'hạ xuống hypothesis hoặc bổ sung bằng chứng')
        if k == 'persistence' and f['src'] == 'E' and any(a in unused for a in re.findall(r'Reg\w+|CopyFile\w*|MoveFile\w*', f['value'])):
            bad('weak', 'api_unused_inference', 'API persistence nằm trong api_unused: có thể là import của payload, chưa chắc là hành vi', 'đối chiếu import của PE đã giải mã')
    return items

# lớp 2: reviewer.py (hồ sơ tự chứa + giao thức thao tác chỉ đọc, chạy trên mọi LLM)

# ---------- trạng thái và vòng ----------
def state(c):
    p = os.path.join(DIR(c), 'state.json')
    return json.load(open(p)) if os.path.exists(p) else {'rounds': [], 'stopped': False}

def save_state(c, s):
    s['rule_version'] = C.REVIEW_RULE_VERSION
    os.makedirs(DIR(c), exist_ok=True); json.dump(s, open(os.path.join(DIR(c), 'state.json'), 'w'), ensure_ascii=False, indent=1)

def severity(kind, v, check):
    """Mức high/low do luật quyết định, không tin severity do model trả."""
    if v != 'fail': return 'low'
    return 'high' if (kind in GATING or check in HARD_CHECKS) else 'low'

def verdict(items): return 'FAIL' if any(i['verdict'] == 'fail' and i['severity'] == 'high' for i in items) else 'PASS'

def attempt(rounds):
    """Số vòng đã tính kể từ lượt PASS gần nhất mà cổng chấp nhận (có lớp 2; state cũ thiếu `reviewer` coi như có). Giới hạn MAX_ROUNDS áp cho con số này,
    không cho tổng số vòng của case: case đã PASS rồi thêm fact được sửa một lượt như case mới. PASS chỉ-lớp-máy không đặt lại (không thì né được giới hạn miễn phí)."""
    n = 0
    for r in reversed(rounds or []):
        if r.get('verdict') == 'PASS' and '+' in (r.get('reviewer') or '+'): break
        n += 1
    return n

def stop_report(c, s):
    ns = [r['n'] for r in s.get('rounds') or []][-2:] or [1, 2]   # hai vòng cuối thực tế (số vòng tăng dần suốt đời case, không nhất thiết là 1 và 2)
    rj = lambda n: json.load(open(os.path.join(DIR(c), f'r{n}', 'review.json')))
    r2 = rj(ns[-1]); r1 = rj(ns[-2]) if len(ns) > 1 else {'items': []}
    n1, n2 = (ns[-2] if len(ns) > 1 else '-'), ns[-1]
    f1 = {i['id']: i for i in r1['items'] if i['verdict'] == 'fail'}
    L = [f'# Phản biện không đạt: {c}', '', f'Dừng sau {MAX_ROUNDS} lần review FAIL liên tiếp ({now()}). `report --final` bị chặn.', '',
         f'## Fact còn fail sau review {n2}', '', '| id | Mức | Lỗi | Vị trí | Cách kiểm lại |', '|---|---|---|---|---|']
    fl = [i for i in r2['items'] if i['verdict'] == 'fail']
    L += [f"| {i['id']} | {i['severity']} | {i['problem']} | `{i['where']}` | {i['redo']} |" for i in fl]
    L += ['', '## Diễn biến từng fact', '']
    for i in fl:
        L.append(f"- **{i['id']}**: review {n1}: {f1[i['id']]['problem'] if i['id'] in f1 else '(chưa bị chỉ ra, lỗi mới do lượt sửa)'} → review {n2}: {i['problem']}")
    new = [i['id'] for i in fl if i['id'] not in f1]
    L += ['', f"Fact lỗi mới phát sinh sau lượt sửa: {', '.join(new) or 'không'}", '', '## Tác động', '']
    cur = C.load(c)
    L += [f"- {i['id']} ({cur[i['id']]['kind']}) đang treo: {cur[i['id']]['value'][:100]}" for i in fl if i['id'] in cur]
    L += ['', '## Việc tiếp theo (người quyết định)', '', '1. Phân tích tay các fact trên rồi chạy lại `review.py review` (mở bộ đếm mới).',
          '2. Hạ fact xuống `hypothesis`/`retracted` bằng fact mới có `supersedes`.',
          f'3. Chấp nhận rủi ro: tạo `{DIR(c)}/OVERRIDE` có dòng `facts_sha256={facts_sha(c)}`, `approved_by=`, `reason=`, và ghi vào mục hạn chế của báo cáo.']
    open(os.path.join(DIR(c), 'STOP_REPORT.md'), 'w', encoding='utf-8').write('\n'.join(L) + '\n')
    return fl

def rescore(c, s, h):
    """Tính lại severity/verdict của các vòng đã lưu theo luật hiện tại (0 lời gọi LLM). None = không áp dụng được."""
    rs = s.get('rounds') or []
    if not rs or rs[-1].get('facts_sha256') != h: return None   # facts đã đổi: verdict cũ hết hiệu lực
    P = [os.path.join(DIR(c), f"r{r['n']}", 'review.json') for r in rs]
    if not all(os.path.exists(p) for p in P): return None
    R = [json.load(open(p)) for p in P]
    if not all(isinstance(r.get('items'), list) for r in R): return None   # items rỗng = vòng sạch (hợp lệ); thiếu khóa = file hỏng/cũ
    cur = C.load(c)
    for r, p, rd in zip(R, P, rs):
        for i in r['items']: i['severity'] = severity(cur.get(i['id'], {}).get('kind'), i['verdict'], i.get('check'))
        iso = r.get('isolation')
        r['verdict'] = 'FAIL' if (iso and not iso.get('valid')) else verdict(r['items'])
        json.dump(r, open(p, 'w'), ensure_ascii=False, indent=1)
        rd['verdict'], rd['weak'] = r['verdict'], sum(1 for i in r['items'] if i['verdict'] == 'weak')
        if r.get('reviewer'): rd['reviewer'] = r['reviewer']   # giữ lớp reviewer để gate biết vòng có lớp LLM (review.json cũ không có -> để trống = tương thích ngược)
    last = rs[-1]
    s = dict(s, rounds=rs, stopped=False)
    if last['verdict'] == 'FAIL' and attempt(rs) >= MAX_ROUNDS: s.update(stopped=True, reset_for=h)
    print(f"re-score theo luật v{C.REVIEW_RULE_VERSION}: review {last['n']} {last['verdict']} (không gọi LLM)")
    return s

# ---------- chạy nền: không phụ thuộc agent có chế độ nền hay timeout lệnh dài ----------
def bg_pid(c):
    """pid của review đang chạy nền cho case này, hoặc None."""
    try: pid = int(open(os.path.join(DIR(c), 'run.pid')).read().split()[0])
    except (OSError, ValueError, IndexError): return None
    try: return pid if b'_bg' in open(f'/proc/{pid}/cmdline', 'rb').read() else None
    except FileNotFoundError: return None
    except OSError:   # không có /proc (macOS): chỉ kiểm tiến trình còn sống
        try: os.kill(pid, 0); return pid
        except OSError: return None

def tail(p, n):
    try: return ''.join(open(p, encoding='utf-8', errors='replace').readlines()[-n:]).rstrip()
    except OSError: return ''

def detach(c, cmd, flags):
    """Gọi lặp lại được: lần đầu khởi chạy nền và trả 6; trong lúc chạy in tiến độ và trả 6; xong thì in kết quả và trả mã thật.
    Dành cho agent có timeout lệnh ngắn hoặc không có chế độ nền."""
    d = DIR(c); os.makedirs(d, exist_ok=True)
    pf, lf, rf = (os.path.join(d, x) for x in ('run.pid', 'run.log', 'run.rc'))
    p = bg_pid(c)
    if p:
        print(f'ĐANG CHẠY nền pid {p} ({int(datetime.datetime.now().timestamp() - os.path.getmtime(pf))}s). Gọi lại đúng lệnh này để xem tiến độ; không chạy review khác cho case này.')
        print(tail(lf, 5)); return 6
    if os.path.exists(rf):
        rc = int(open(rf).read().strip() or 1)
        print(f'XONG chạy nền (mã {rc}), log {lf}:\n' + tail(lf, 40))
        for x in (rf, pf):
            if os.path.exists(x): os.remove(x)
        return rc
    if os.path.exists(pf):
        print(f'Lần chạy nền trước đã chết mà không ghi kết quả. Log {lf}:\n' + tail(lf, 20)
              + '\nThường gặp: (1) sandbox của agent giết tiến trình con khi lệnh kết thúc: bỏ --detach, chạy `flow.py review CASE --llm` bằng chế độ lệnh nền của chính agent rồi chờ nó báo xong; (2) mạng tới API của backend lớp 2 bị chặn. Khắc phục rồi gọi lại đúng lệnh này.')
        os.remove(pf); return 7
    pr = subprocess.Popen([sys.executable, '-u', os.path.abspath(__file__), '_bg', cmd, c] + flags, stdout=open(lf, 'w'), stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL, start_new_session=True, cwd=os.getcwd())
    open(pf, 'w').write(str(pr.pid))
    print(f'ĐÃ CHẠY NỀN {cmd} {c} (pid {pr.pid}), log {lf}. Gọi lại đúng lệnh này để xem tiến độ và lấy kết quả (mã 6 = đang chạy).'); return 6

def review(c, llm=False, force=False, hint=True, preview=None):
    # preview: lời gọi trực tiếp thiếu --llm chỉ xem trước (không tính vòng, cổng không chấp nhận). loop truyền preview=False để vẫn tạo vòng chỉ-máy.
    if preview is None: preview = not llm
    p = bg_pid(c)
    if p and p != os.getpid(): print(f'ĐANG CÓ review chạy nền pid {p} cho case này: gọi lại lệnh với --detach để xem kết quả'); return 6
    s, h = state(c), facts_sha(c)
    if s.get('rule_version') != C.REVIEW_RULE_VERSION:   # luật cổng đổi: tính lại verdict từ review.json, không có thì mở bộ đếm mới
        s = rescore(c, s, h) or {'rounds': [], 'stopped': False, 'reset_for': None}
        save_state(c, s)
        if s['stopped']: stop_report(c, s)
    if s['stopped'] and not (os.path.exists(os.path.join(DIR(c), 'OVERRIDE')) or s.get('reset_for') != h):
        print(f'STOPPED: xem {DIR(c)}/STOP_REPORT.md'); return 2
    if s['stopped'] and s.get('reset_for') != h: s.update(stopped=False, rounds=[])
    if s['rounds'] and s['rounds'][-1]['facts_sha256'] == h and not force:
        last = s['rounds'][-1]; print(f"facts chưa đổi từ review {last['n']}: {last['verdict']} (không tính thêm lần)"); return 0 if last['verdict'] == 'PASS' else 1
    items = mech(c)
    if preview:   # lớp máy một mình KHÔNG phải một vòng phản biện (quy tắc skill: lớp 2 LLM bắt buộc). Chạy xem trước, không tính vào bộ đếm, cổng không chấp nhận.
        fl = [i for i in items if i['verdict'] == 'fail']; weak = sum(1 for i in items if i['verdict'] == 'weak')
        v = verdict(items)
        print(f'xem trước lớp máy (KHÔNG tính vào {MAX_ROUNDS} lần, cổng không chấp nhận): {v}  (fail {len(fl)}, weak {weak})')
        for i in fl[:15]: print(f"  FAIL {i['id']} [{i['severity']}] {i['problem']} @ {i['where']} -> {i['redo']}")
        print(f'BƯỚC KẾ: chạy có lớp 2 để tính vòng và mở cổng: `flow.py review {shlex.quote(c)} --llm --detach`'); return 0 if v == 'PASS' else 1
    k = (s['rounds'][-1]['n'] if s['rounds'] else 0) + 1   # số vòng (tên thư mục r<k>) tăng dần suốt đời case
    a = attempt(s['rounds']) + 1                            # lượt thứ mấy kể từ lần PASS gần nhất: giới hạn MAX_ROUNDS tính theo số này
    miss, iso = [], None
    if llm:
        ids = [i for i, f in C.load(c).items() if f['status'] != 'retracted']
        import reviewer
        try: li, miss, iso = reviewer.run(c, k, ids, items)
        except reviewer.Pending as e: print(f'CHỜ (manual): {e}'); return 4
        if iso['valid']: items += li
    v = verdict(items)
    if llm and not iso['valid']: v = 'FAIL'
    os.makedirs(os.path.join(DIR(c), f'r{k}'), exist_ok=True)
    json.dump(dict(round=k, facts_sha256=h, reviewer='mech' + ('+' + iso['backend'] if llm else ''), verdict=v, items=items, missing=miss, isolation=iso, ts=now()),
              open(os.path.join(DIR(c), f'r{k}', 'review.json'), 'w'), ensure_ascii=False, indent=1)
    weak = sum(1 for i in items if i['verdict'] == 'weak')
    s['rounds'].append(dict(n=k, facts_sha256=h, verdict=v, weak=weak, reviewer='mech' + ('+' + iso['backend'] if llm else '')))
    fl = [i for i in items if i['verdict'] == 'fail']
    print((f'review {k}/{MAX_ROUNDS}' if a == k else f'review {k} (lượt {a}/{MAX_ROUNDS} kể từ lần PASS gần nhất)') + f': {v}  (fail {len(fl)}, weak {weak}' + (f", lớp 2 {iso['backend']}: {iso['turns']} lượt, {iso['requests']} thao tác, " + ('cô lập OK' if iso['valid'] else 'KHÔNG HỢP LỆ: ' + '; '.join(iso['invalid_reasons'])) if iso else '') + ')')
    for i in fl[:15]: print(f"  FAIL {i['id']} [{i['severity']}] {i['problem']} @ {i['where']} -> {i['redo']}")
    if hint and v == 'FAIL' and a < MAX_ROUNDS: print(f'BƯỚC KẾ: sửa từng mục fail/weak theo where/redo (ghi fact mới có supersedes, cập nhật báo cáo), rồi chạy lại `flow.py review {shlex.quote(c)} --llm --detach`')
    if hint and v == 'PASS': print(f'BƯỚC KẾ: flow.py next {shlex.quote(c)}')
    if v == 'FAIL' and a >= MAX_ROUNDS:
        s['stopped'], s['reset_for'] = True, h; save_state(c, s); stop_report(c, s)
        hi = sum(1 for i in fl if i['severity'] == 'high')
        print('\n' + '=' * 60 + f"\nSTOPPED {c}: phản biện không đạt sau {MAX_ROUNDS} lần review FAIL liên tiếp\nfail mức high: {hi}, low: {len(fl) - hi}\nbáo cáo: {DIR(c)}/STOP_REPORT.md\n" + '=' * 60)
        return 2
    save_state(c, s)
    return 0 if v == 'PASS' else 1

def report_todo(c):
    """Fact do phiên sửa không có công cụ đổi mà báo cáo viết tay (C.report_md) chưa nhắc tới id. Kiểm nội dung, không kiểm mtime: `touch` không được coi là đã cập nhật."""
    p, r = os.path.join(DIR(c), 'report_todo.json'), C.report_md(c)
    if not os.path.exists(p): return []
    txt = open(r, encoding='utf-8', errors='replace').read() if os.path.exists(r) else ''
    items = [x if isinstance(x, dict) else dict(id=x.split(' ')[0], line=x) for x in json.load(open(p, encoding='utf-8'))]   # chuỗi: định dạng cũ
    return [x for x in items if not re.search(r'(?<![\w.])' + re.escape(x['id']) + r'(?![\w]|\.\w)', txt)]   # theo ranh giới: f1.r10 không tính cho f1.r1

def _norm(ln): return re.sub(r'\s+', ' ', ln.strip().lstrip('>').strip())

BLANK_OLD = ('_(mỗi mục ghi nguồn S/E/V và trỏ tới file evidence + dòng)_',)   # dòng giữ chỗ của template bản trước: báo cáo tạo từ khung cũ vẫn phải bị bắt
def blank_lines():
    """Dòng giữ chỗ của templates/report.md, suy từ chính template (đổi template không phải sửa ở đây): hàng bảng chỉ có nhãn
    (`| Mục | | |`), gợi ý `_(…)_`, dòng `(…)` đứng riêng. Bỏ dòng có {CASE}/{DATE} (đã điền khi tạo case)."""
    t = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'templates', 'report.md'), encoding='utf-8').read()
    return [s for s in map(_norm, t.splitlines()) if '{' not in s and (re.fullmatch(r'\|[^|]+\|(?: ?\|)+', s) or re.search(r'_\([^)]*\)_', s) or re.fullmatch(r'\([^)]+\)', s))]

DEADDROP = ('raw.githubusercontent.com', 'gist.githubusercontent.com', 'gist.github.com', 'pastebin.com', 'paste.ee', 'telegra.ph', 't.me', 'docs.google.com', 'drive.google.com')
def lookup_hint(c):
    """Mẫu lấy địa chỉ máy chủ từ nơi chứa nội dung công cộng (fact url còn hiệu lực có host trong DEADDROP) mà chưa evidence lookup_* nào ghi URL đó:
    địa chỉ C2 thật chưa có trong báo cáo. Trả MỘT câu nhắc hỏi người dùng (FLOW.md mục 0), không có lệnh nào để chạy; '' nếu không áp dụng.
    Chỉ là lời nhắc: không chặn DONE, không đổi trạng thái của next. Danh sách host là gợi ý, không đầy đủ."""
    def norm(v):   # token đầu của value, bỏ defang thường gặp (hxxp, [.]); value là văn bản tự do lấy từ mẫu/giả lập
        t = str(v or '').split()
        return re.sub(r'^hxxp', 'http', t[0].replace('[.]', '.'), flags=re.I) if t else ''
    def host(u):   # thiếu scheme thì coi phần đầu là host; urlsplit ném ValueError với ngoặc vuông lệch
        try: return (urllib.parse.urlsplit(u if '://' in u else '//' + u).hostname or '').lower()
        except ValueError: return ''
    urls = {i: norm(f.get('value')) for i, f in C.load(c).items() if f.get('kind') == 'url' and f.get('status', 'active') == 'active'}
    urls = {i: u for i, u in urls.items() if host(u) in DEADDROP}
    if not urls: return ''
    def key(u):   # để so bằng nhau: bỏ defang và scheme, host về chữ thường, path giữ nguyên, bỏ '/' cuối
        h, sep, rest = re.sub(r'^[a-z]+://', '', re.sub(r'^hxxp', 'http', u.replace('[.]', '.'), flags=re.I), flags=re.I).partition('/')
        return (h.lower() + sep + rest).rstrip('/')
    E = os.path.join(c, 'report', 'evidence'); seen = set()
    for n in sorted(os.listdir(E)) if os.path.isdir(E) else ():   # như lint (case.lookup_issue): tên lookup_* không phân biệt hoa thường
        if n.lower().startswith('lookup_') and os.path.isfile(os.path.join(E, n)):
            seen |= {key(t.strip('"\'<>(),;')) for t in open(os.path.join(E, n), encoding='utf-8', errors='replace').read(65536).split()}
    ids = sorted(i for i, u in urls.items() if key(u) not in seen)   # chỉ thôi nhắc URL nào có ĐÚNG trong một evidence lookup_* (URL dài hơn, RDAP, URL khác không tính)
    if not ids: return ''
    return (f"  lưu ý (không chặn): fact {', '.join(ids)} là URL nơi mẫu lấy địa chỉ máy chủ lúc chạy, chưa evidence lookup_* nào ghi URL này: địa chỉ C2 thật chưa có. "
            'KHÔNG tự tra. Hỏi người dùng theo FLOW.md mục 0 (đồng ý riêng cho case này, đường mạng riêng, duyệt đúng URL); '
            'chưa được đồng ý hoặc phiên không có người trực thì chỉ ghi điều này vào mục hạn chế của báo cáo.')

def report_relation(c):
    """Case có từ hai mẫu trở lên: báo cáo viết tay phải có mục nói về quan hệ giữa các mẫu (tiêu đề chứa 'Quan hệ giữa'). Trả câu nhắc hoặc ''."""
    if len(C.sources(c)) < 2 or 'C12' in accepted(c): return ''   # C12 đã được chấp nhận là hạn chế (next --accept C12=lý do): không đòi mục báo cáo
    r = C.report_md(c); t = open(r, encoding='utf-8', errors='replace').read() if os.path.isfile(r) else ''
    if re.search(r'(?im)^#{1,6} .*quan hệ giữa', t): return ''
    return f"{r} chưa có mục 'Quan hệ giữa các mẫu' (case có {len(C.sources(c))} mẫu): thêm tiêu đề đó, bối cảnh thu mẫu, bảng nhận định / mức (direct, shared, context, unrelated) / trạng thái (đã chứng minh hay giả thuyết) / fact relation làm căn cứ"

def report_blank(c):
    """Dòng giữ chỗ của template còn nguyên trong báo cáo viết tay (C.report_md): còn thì phần chữ chưa được viết, case không được DONE.
    So nguyên dòng (bỏ khoảng trắng thừa và dấu > của blockquote): dòng đã viết lại, dù chỉ một phần, không bị tính."""
    r = C.report_md(c)
    L = {_norm(x) for x in open(r, encoding='utf-8', errors='replace')} if os.path.isfile(r) else set()
    return [b for b in blank_lines() + list(BLANK_OLD) if b in L]

def analyst(c, k):
    """Phiên phân tích sửa lại đúng các fact fail/weak của review k. Kiểm tra facts.jsonl chỉ được nối thêm, mẫu không đổi."""
    rj = json.load(open(os.path.join(DIR(c), f'r{k}', 'review.json')))
    todo = [{x: i.get(x) for x in ('id', 'verdict', 'severity', 'problem', 'where', 'redo')} for i in rj['items'] if i['verdict'] in ('fail', 'weak')]
    fp = os.path.join(c, 'facts.jsonl'); before = open(fp, 'rb').read()
    samples = sample_hashes(c)
    name = os.path.basename(os.path.abspath(c))
    sysp = open(os.path.join(HERE, 'review', 'analyst.md'), encoding='utf-8').read().replace('CASE', name).replace('{SKILL}', HERE)
    prm = open(os.path.join(HERE, 'review', 'analyst_prompt.tmpl'), encoding='utf-8').read().replace('{CASE}', name).replace('{SKILL}', HERE).replace('{ROUND}', str(k)).replace(
        '{ITEMS}', json.dumps(todo, ensure_ascii=False, indent=1))
    if CFG.ANALYST_LLM_CMD: cmd, prm = shlex.split(CFG.ANALYST_LLM_CMD), sysp + '\n\n---\n\n' + prm   # agent khác có quyền sửa file, chạy không tương tác
    else:
        cmd = [CFG.CLAUDE, '-p', '--no-session-persistence', '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}', '--settings', '{"disableAllHooks":true}',
               '--disable-slash-commands', '--system-prompt', sysp, '--permission-mode', 'acceptEdits',
               '--allowedTools', 'Read,Grep,Edit,Write,Bash(python3:*),Bash(sed:*),Bash(grep:*),Bash(cat:*),Bash(ls:*),Bash(head:*),Bash(tail:*)',
               '--disallowedTools', 'Agent,WebFetch,WebSearch,Bash(wine:*),Bash(*winemu*)', '--output-format', 'text']
    no_tool = not CFG.ANALYST_LLM_CMD and CFG.review_backend() in NO_TOOL
    if no_tool:
        import reviewer
        try: rc, log = reviewer.analyst(c, k, todo)
        except (OSError, RuntimeError, ValueError, KeyError, IndexError, TypeError) as e: rc, log = 1, f'{type(e).__name__}: {e}'   # gồm server trả JSON hỏng hoặc thiếu choices
        r = subprocess.CompletedProcess(cmd, rc, log, '')
    else:   # pefile/capstone cài bằng pip (máy không có apt) nằm ở REA_PYLIB: đưa vào PYTHONPATH cho python3 của phiên sửa
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in (CFG.PYLIB, os.environ.get('PYTHONPATH', '')) if p)) if os.path.isdir(CFG.PYLIB) else None
        r = subprocess.run(cmd, input=prm, cwd=CFG.REA, capture_output=True, text=True, timeout=3600, env=env)
    open(os.path.join(DIR(c), f'r{k}', 'analyst_out.txt'), 'w').write(r.stdout + r.stderr)
    after = open(fp, 'rb').read()
    bad = [f'phiên sửa fact lỗi (mã {r.returncode}): {(r.stdout + r.stderr).strip()[-200:]}'] if r.returncode else []   # vd hết hạn mức LLM
    if not after.startswith(before): bad.append('facts.jsonl bị sửa/xóa dòng cũ (chỉ được nối thêm)')
    bad += [f'mẫu đổi: {p}' for p, h in samples.items() if not os.path.exists(p) or sha_file(p) != h]
    if bad:
        open(fp, 'wb').write(before); print('PHÂN TÍCH LẠI BỊ HỦY, đã khôi phục facts.jsonl: ' + '; '.join(bad))
    elif no_tool and after != before:   # mô hình không sửa được phần chữ: ghi lại để next và report --final chặn tới khi báo cáo viết tay được cập nhật
        new = [dict(id=f['id'], line=f"{f['id']} (thay {f['supersedes']}) -> {f['status']}: {f['value'][:80]}") for f in map(json.loads, after[len(before):].decode('utf-8').splitlines())]
        json.dump(report_todo(c) + new, open(os.path.join(DIR(c), 'report_todo.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
        print('Lưu ý: LLM không có công cụ chỉ sửa facts; cập nhật báo cáo report/report-<ngày>.md và ghi id fact mới vào bảng đính chính')
    return not bad, len(todo), after != before

def loop(c, llm=True):
    """review -> (FAIL) phân tích lại đúng các fact lỗi -> review lần 2 -> (FAIL) dừng + STOP_REPORT. Không cần người xác nhận giữa chừng."""
    code = review(c, llm, hint=False, preview=False)   # loop tự sửa và review lại: không in BƯỚC KẾ thủ công; vòng chỉ-máy vẫn tạo review.json cho analyst (cổng vẫn chặn)
    while code == 1:
        k = state(c)['rounds'][-1]['n']
        if CFG.review_backend() not in ('claude', *NO_TOOL) and not CFG.ANALYST_LLM_CMD:   # không có phiên analyst riêng: agent đang chạy flow tự sửa (SKILL.md, vòng phản biện bước 2)
            print(f'HANDOFF: agent hiện tại sửa các mục fail/weak ở trên theo where/redo, rồi chạy lại `flow.py review {c} --llm`'); return 3
        print(f'-- phân tích lại sau review {k}...')
        ok, n, changed = analyst(c, k)
        print(f'-- phân tích lại: {n} mục, facts {"đã đổi" if changed else "KHÔNG đổi"}' + ('' if ok else ', bị hủy'))
        if not ok or not changed:   # không tiêu lần review 2 cho facts không đổi; chạy lại review-loop sẽ tiếp từ bước sửa
            print('DỪNG: phân tích lại không tạo thay đổi hợp lệ; xem work/review/r%d/analyst_out.txt rồi chạy lại review-loop' % k); return 5
        code = review(c, llm, force=True, hint=False, preview=False)
    return code

def gate(c):
    """(ok, lý do). Dùng cho report --final và next."""
    s = state(c)
    if not os.path.exists(os.path.join(c, 'facts.jsonl')): return False, 'chưa có facts.jsonl'
    h = facts_sha(c)
    ov = os.path.join(DIR(c), 'OVERRIDE')
    if os.path.exists(ov) and f'facts_sha256={h}' in open(ov).read(): return True, 'OVERRIDE do người dùng duyệt'
    if s.get('rule_version') != C.REVIEW_RULE_VERSION: return False, 'cổng đổi luật severity: chạy lại review'
    if s['stopped'] and s.get('reset_for') == h: return False, 'đã STOPPED sau 2 lần review'
    last = s['rounds'][-1] if s['rounds'] else None
    if last and last['facts_sha256'] == h and last['verdict'] == 'PASS':
        rv = last.get('reviewer')   # thiếu = state trước bản sửa (tương thích ngược, chấp nhận); 'mech' thuần = vòng chỉ-lớp-máy, không đủ
        if rv is not None and '+' not in rv:
            return False, 'review PASS gần nhất chỉ có lớp máy; chạy lại có --llm để mở cổng'
        for f in C.load(c).values():   # evidence của công cụ có thể đổi sau khi PASS mà facts.jsonl không đổi (sửa công cụ rồi seal lại): kiểm lại ngay tại cổng
            rel, full = C.ev_path(c, f['evidence'])
            if f['status'] != 'retracted' and os.path.isfile(full):   # adhoc.issues tự nhận diện evidence của seal (cùng tiêu chí với lint và mech)
                iss = C.adhoc.issues(c, f, rel, open(full, encoding='utf-8', errors='replace').read())
                if iss: return False, f"fact {f['id']} dẫn evidence công cụ không còn hợp lệ ({iss[0][0]}): {iss[0][2]}"
        return True, f"review {last['n']} PASS"
    return False, 'chưa có review PASS khớp facts.jsonl hiện tại'

# ---------- điểm dừng sớm ----------
def accepted(c, strict=False):
    """Hạn chế đã chấp nhận {Cx: lý do}. File hỏng: mặc định cảnh báo và coi như rỗng (next/report vẫn chạy);
    strict=True (sắp ghi đè, vd next --accept) thì dừng để không làm mất các mục cũ."""
    p = os.path.join(c, 'work', 'accepted.json')
    if not os.path.exists(p): return {}
    def bad(why):
        if strict: raise SystemExit(f'{p} hỏng ({why}): sửa tay hoặc xóa file rồi chạy lại; không ghi đè để khỏi mất các mục đã chấp nhận')
        print(f'cảnh báo: bỏ qua {p} ({why})', file=sys.stderr); return {}
    try: d = json.load(open(p, encoding='utf-8'))
    except UnicodeDecodeError:                      # file cũ ghi bằng encoding mặc định của máy
        try: d = json.load(open(p))
        except (ValueError, OSError) as e: return bad(f'đọc lỗi: {e}')
    except (ValueError, OSError) as e: return bad(f'đọc lỗi: {e}')
    if not isinstance(d, dict): return bad('không phải object JSON')
    return {str(k): '' if v is None else str(v) for k, v in d.items()}

def accept_args(a):
    """Gộp mọi cờ --accept của dòng lệnh; cờ đứng cuối mà thiếu giá trị thì dừng với lỗi rõ thay vì bỏ qua lặng lẽ."""
    if a and a[-1] == '--accept': raise SystemExit('--accept cần giá trị: --accept Cx=lý do')
    v = [a[i + 1] for i, x in enumerate(a[:-1]) if x == '--accept']
    if any(x.startswith('-') for x in v): raise SystemExit('--accept cần giá trị, không phải một cờ khác: --accept Cx=lý do')
    return '; '.join(v)

def next_step(c, accept=''):
    acc = accepted(c, strict=bool(accept))
    for kv in filter(None, map(str.strip, re.split(r'[;,]\s*(?=C\d+=)', accept))):   # tách trước 'Cx=' nên lý do được chứa dấu phẩy
        k, _, why = kv.partition('=')
        if not why: raise SystemExit(f'--accept {k} cần lý do: {k}=lý do')
        acc[k] = why
    if accept: json.dump(acc, open(os.path.join(c, 'work', 'accepted.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    rows = C.check(c)
    todo = [(k, v, n) for k, v, n in rows if not (v == 'ok' or v.startswith('n/a')) and k.split()[0] not in acc and k.split()[0] != 'C0']
    ok, why = gate(c)
    if not ok and why.startswith('đã STOPPED'):   # cổng đã đóng: báo dừng trước mọi việc khác, không dẫn agent đi phân tích thêm
        print(f'STOPPED: {why} -> dừng, báo người dùng nội dung {DIR(c)}/STOP_REPORT.md (không review lại, không phân tích thêm, không tự tạo OVERRIDE)'); return 1
    try: lh = lookup_hint(c)
    except Exception: lh = ''   # lời nhắc không bao giờ được làm next thất bại
    if lh: print(lh)
    for k, v, n in todo: print(f'  còn thiếu: {k:<30} {v:<8} next: {n}')
    for k, why_ in acc.items(): print(f'  chấp nhận hạn chế: {k}: {why_}')
    if todo and C.mode(c) == 'light': print('NEED_MORE (light): làm tiếp bằng tầng tĩnh (flow.py dec, rea inspect-*). Mục còn thiếu cần giả lập hoặc công cụ ad-hoc thì nâng chế độ: flow.py mode ' + shlex.quote(c) + ' full, hoặc chấp nhận hạn chế: next --accept Cx=lý do'); return 1
    try:   # vòng VM có kết quả chưa đọc: nhắc trước mọi nhánh khác, kể cả khi C13 đã được chấp nhận hoặc checklist đã đủ (kết quả mới có thể đổi kết luận)
        from vm import spec as VS; ur = VS.unread(c)
    except Exception: ur = ''
    if ur: print(ur); return 1
    if todo and 'C13' not in acc:   # tầng T5: có fact observe và VM đã bật thì dẫn sang vmspec/vm-run; lời nhắc không bao giờ được làm next thất bại
        try:
            from vm import spec as VS; lr = (state(c).get('rounds') or [{}])[-1]
            vh, stop_ = VS.next_hint(c, ok, bool(bg_pid(c)), f"{DIR(c)}/r{lr['n']}/" if lr.get('verdict') == 'FAIL' and lr.get('facts_sha256') == facts_sha(c) else '')
        except Exception: vh, stop_ = '', False
        if vh: print(vh)
        if stop_: return 1
    if todo: print('NEED_MORE: quay lại tầng rẻ hơn (T2/T3) cho các mục trên; chỉ cân nhắc VM khi mục còn thiếu mà tầng rẻ không lấy được'); return 1
    v = C.verdict(c); vmsg = ''
    if v['inferred'] or v['key'] == 'unknown':   # chưa có fact verdict hiệu lực đúng dạng: nhãn đầu báo cáo đang là suy tạm hoặc chưa xác định
        head = (f"fact phân loại `{v['id']}` có value sai dạng" if v['id'] and not v['inferred'] else 'chưa có fact phân loại (kind=verdict, status=active)')
        vmsg = (head + ": ghi value='malicious|suspicious|nofind|benign: lý do' dựa trên HÀNH VI đã chứng minh; "
                'case nhiều mẫu thì một fact cho cả bộ theo mẫu nặng nhất, công cụ lưỡng dụng xét cùng các mẫu thu kèm (FLOW.md mục 3)')
    if not ok:
        s = state(c); last = (s.get('rounds') or [{}])[-1]
        if last.get('verdict') == 'FAIL' and last.get('facts_sha256') == facts_sha(c):   # facts chưa sửa sau lần FAIL: review lại vô ích; xét TRƯỚC lời đòi verdict để không mất lời nhắc sửa
            print(f"NEED_FIX: review {last['n']} FAIL, facts chưa đổi -> sửa từng mục theo where/redo trong {DIR(c)}/r{last['n']}/ (fact mới có supersedes), rồi flow.py review {shlex.quote(c)} --llm --detach"
                  + (f'. Cùng đợt sửa này: {vmsg}' if vmsg else '')); return 1
        if vmsg and not bg_pid(c): print(f'NEED_MORE: {vmsg}; ghi trước khi review để không tốn thêm lượt'); return 1   # đang có review nền: không dẫn đi ghi fact (đổi facts làm lượt đang chạy vô hiệu), để NEED_REVIEW lấy kết quả
        if bg_pid(c): print(f'NEED_REVIEW: đang có review chạy nền -> gọi lại `flow.py review {shlex.quote(c)} --llm --detach` để lấy kết quả; KHÔNG ghi hay sửa fact trong lúc chờ (đổi facts làm lượt đang chạy vô hiệu)'); return 1
        print(f'NEED_REVIEW: {why} -> trước hết ghi đủ fact và chạy `flow.py review {shlex.quote(c)}` (xem trước lớp máy, không tốn lượt) cho tới khi sạch; rồi MỘT lần `flow.py review {shlex.quote(c)} --llm --detach` (mỗi lượt lớp 2 ~3-5 phút, ~0,5-1 USD; thêm fact giữa các lượt làm tốn thêm lượt)'); return 1
    if vmsg: print(f'  lưu ý (không chặn): {vmsg}')   # case đã qua cổng từ trước khi có yêu cầu này: chỉ nhắc
    rb = report_blank(c)
    if rb:
        print(f'NEED_REPORT: phản biện đạt nhưng {C.report_md(c)} vẫn còn phần giữ chỗ của template (phần chữ chưa viết); viết báo cáo tiếng Việt từ facts: '
              'tóm tắt, chuỗi thực thi, phân tích chi tiết (nguồn S/E/V + evidence#L), bảng đính chính, IOC, hạn chế/OPSEC, bảng evidence, rồi chạy lại next. Dòng giữ chỗ còn lại:')
        for x in rb: print(f'  {x}')
        return 1
    rr = report_relation(c)
    if rr: print(f'NEED_REPORT: {rr}, rồi chạy lại next'); return 1
    rt = report_todo(c)
    if rt:
        print(f'NEED_REPORT: phản biện đạt nhưng {C.report_md(c)} chưa nhắc các fact đã sửa; cập nhật phần chữ, ghi id vào bảng đính chính, rồi chạy lại next:')
        for x in rt: print(f"  {x['line']}")
        return 1
    print('DONE: checklist đủ và phản biện đạt -> flow.py report --final rồi đóng case. KHÔNG cần chạy VM.' + (' Ghi các mục chấp nhận vào mục hạn chế.' if acc else ''))
    return 0

# ---------- selftest ----------
def selftest():
    import types
    c = tempfile.mkdtemp(); E = os.path.join(c, 'report', 'evidence'); os.makedirs(E); os.makedirs(os.path.join(c, 'work', 'sample'))
    open(os.path.join(c, 'work', 'sample', 'a.bin'), 'wb').write(b'abc')
    real = hashlib.sha256(b'abc').hexdigest()
    open(os.path.join(E, 'emu_x.txt'), 'w').write('host evil-c2.example.com:443\nHKCU\\\\Software\\\\Run\n')
    open(os.path.join(E, 'tri.txt'), 'w').write('nothing relevant\nfixed\n')
    A = lambda **kw: C.add(c, **kw)
    A(id='ok1', kind='c2', value='evil-c2.example.com:443', src='E', evidence='report/evidence/emu_x.txt#L1')
    A(id='h1', kind='hash', value=real + ' a.bin', src='S', evidence='report/evidence/tri.txt')
    A(id='bad_h', kind='hash', value='0' * 64, src='S', evidence='report/evidence/tri.txt')            # sai hash
    A(id='bad_c2', kind='c2', value='other-host.example.net', src='E', evidence='report/evidence/emu_x.txt')   # không có trong evidence
    A(id='bad_src', kind='file', value='whatever.dat', src='S', evidence='report/evidence/emu_x.txt')   # S dẫn evidence giả lập
    A(id='bad_line', kind='c2', value='evil-c2.example.com', src='E', evidence='report/evidence/emu_x.txt#L99')
    A(id='bad_low', kind='string', value='lowkind-token-zzz', src='S', evidence='report/evidence/tri.txt')   # kind không gating
    A(id='weak1', kind='family', value='x', src='S', evidence='report/evidence/tri.txt', note='có thể là họ X')
    its = mech(c); by = {i['id'] for i in its}; ck = {(i['id'], i['check']) for i in its}
    assert 'ok1' not in by and 'h1' not in by, its
    assert ('bad_h', 'hash_recompute') in ck and all(i['severity'] == 'high' for i in its if i['id'] == 'bad_h'), its
    assert {('bad_c2', 'value_in_evidence'), ('bad_src', 'src_vs_evidence'), ('bad_line', 'evidence_line')} <= ck, its
    assert all(i['severity'] == 'high' for i in its if i['id'] == 'bad_low'), its   # fail check cứng luôn high
    assert ('weak1', 'status_vs_note') in ck
    # lớp 2 giả (không gọi LLM/mạng): trả iso hợp lệ backend 'stub', không thêm fail. review có llm=True để tính vòng thật.
    stub = types.ModuleType('reviewer'); stub.Pending = type('Pending', (Exception,), {})
    stub.run = lambda c, k, ids, items: ([], [], dict(valid=True, backend='stub', turns=1, requests=0, invalid_reasons=[]))
    sys.modules['reviewer'] = stub
    rv = lambda **kw: review(c, llm=True, **kw)
    assert review(c) == 1                                         # không --llm: chỉ xem trước, KHÔNG tính vòng
    assert len(state(c).get('rounds') or []) == 0 and not gate(c)[0]
    assert rv() == 1 and rv() == 1                                # facts chưa đổi: không tính thêm lần
    assert len(state(c)['rounds']) == 1 and not gate(c)[0]
    assert '+' in state(c)['rounds'][-1]['reviewer']             # vòng mang lớp LLM
    A(id='noise', kind='string', value='abcde-fghij', src='S', evidence='report/evidence/tri.txt', status='retracted')   # đổi facts, vẫn lỗi
    assert rv() == 2 and state(c)['stopped'] and os.path.exists(os.path.join(DIR(c), 'STOP_REPORT.md'))
    assert not gate(c)[0] and rv() == 2
    assert dict((k.split()[0], v) for k, v, _ in C.check(c))['C0'].startswith('fail(stopped)')
    for i in ('bad_h', 'bad_c2', 'bad_src', 'bad_line', 'bad_low'): A(id=i + '2', kind='string', value='fixed', src='S', evidence='report/evidence/tri.txt', supersedes=i)
    assert rv() == 0 and gate(c)[0], mech(c)                       # sửa hết -> bộ đếm mới, PASS
    assert dict((k.split()[0], v) for k, v, _ in C.check(c))['C0'] in ('ok', 'partial')
    assert next_step(c) == 1                                       # checklist còn thiếu nhiều mục

    # luật cũ (state không có rule_version) phải bị coi là chưa review
    st = state(c); st.pop('rule_version', None); json.dump(st, open(os.path.join(DIR(c), 'state.json'), 'w'))
    assert not gate(c)[0] and dict((k.split()[0], v) for k, v, _ in C.check(c))['C0'] == 'missing'
    assert rv(force=True) == 0 and gate(c)[0]                      # review mở bộ đếm mới theo luật hiện tại
    print('OK selftest')

if __name__ == '__main__':
    a = sys.argv[1:]
    if not a or a[0] == '--selftest': selftest(); sys.exit()
    if a[0] == '_bg':   # tiến trình nền do detach() mở: luôn ghi mã thoát, kể cả khi lỗi
        cmd, c, rc = a[1], a[2], 70
        try: rc = review(c, '--llm' in a) if cmd == 'review' else loop(c, '--no-llm' not in a)
        finally:
            rf = os.path.join(DIR(c), 'run.rc'); open(rf + '.tmp', 'w').write(str(rc)); os.replace(rf + '.tmp', rf)
            if os.path.exists(os.path.join(DIR(c), 'run.pid')): os.remove(os.path.join(DIR(c), 'run.pid'))
        sys.exit(rc)
    cmd, c = a[0], a[1]
    if cmd in ('review', 'review-loop') and '--detach' in a: sys.exit(detach(c, cmd, [x for x in a[2:] if x != '--detach']))
    if cmd == 'review': sys.exit(review(c, '--llm' in a))
    elif cmd == 'review-loop': sys.exit(loop(c, '--no-llm' not in a))
    elif cmd == 'gate': ok, why = gate(c); print(('OK ' if ok else 'CHẶN ') + why); sys.exit(0 if ok else 1)
    elif cmd == 'next': sys.exit(next_step(c, accept_args(a)))
    else: raise SystemExit(f'lệnh lạ: {cmd}')
