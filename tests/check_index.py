#!/usr/bin/env python3
"""Test bảng chương trình (flow.py index, static/gindex.py): đọc bảng, tra nơi gọi theo tên và theo địa chỉ cho hàm không tên, bảng bị cắt thì từ chối,
lệnh index ghi evidence và dùng lại bảng đã có. Bảng tổng hợp viết tay, Ghidra được thay bằng hàm giả (không cần cài Ghidra).
Chạy: python3 tests/check_index.py
"""
import os, sys, tempfile, shutil, io, contextlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, '..')))
from static import gindex as GI
import flow

def table(fmt='Executable_and_Linking_Format_(ELF)', extra_f=(), extra_c=()):
    F = [('0x1000', '0x1020', 32, 'main', 'sym', 'func'), ('0x1020', '0x1040', 32, 'FUN_00001020', 'auto', 'func'), ('0x1040', '0x1080', 64, 'FUN_00001040', 'auto', 'func'),
         ('0x2000', '0x2010', 16, '__libc_connect', 'sym', 'func'), ('0x2010', '0x2020', 16, 'socket', 'sym', 'func'), ('0x2020', '0x2030', 16, 'popen', 'sym', 'func'), *extra_f]
    C = [('0x1004', '0x1000', 'main', '0x1020', 'FUN_00001020', 'call'), ('0x1010', '0x1000', 'main', '0x1020', 'FUN_00001020', 'call'),
         ('0x1024', '0x1020', 'FUN_00001020', '0x2010', 'socket', 'call'), ('0x1030', '0x1020', 'FUN_00001020', '0x2000', '__libc_connect', 'call'),
         ('0x1050', '0x1040', 'FUN_00001040', '0x2010', 'socket', 'tail'), *extra_c]
    U = [('0x1060', '0x1040', 'FUN_00001040', 'CALL RAX')]
    S = [('0x1020', 'FUN_00001020', '0x1028', '0x3000', '"ringbuf: bind failed"')]
    head = f'# index t: engine=Ghidra 0.0 định dạng={fmt} ngôn ngữ=x hàm={len(F)} (không tên=2) cạnh gọi={len(C)} gián tiếp CHƯA giải={len(U)} chuỗi theo hàm={len(S)} delta=0x0'
    rows = [('F', *map(str, r)) for r in F] + [('C', *r) for r in C] + [('U', *r) for r in U] + [('S', *r) for r in S]
    return '\n'.join([head, '# giới hạn: thử'] + ['\t'.join(r) for r in rows]) + '\n'

def main():
    T = table(); X = GI.parse(T)
    assert len(X['F']) == 6 and len(X['C']) == 5 and len(X['U']) == 1 and GI.containing(X, 0x1030) == 0x1020 and GI.containing(X, 0x1fff) is None
    # 1. theo tên: nơi gọi nằm trong hàm KHÔNG tên vẫn thấy; tên nội bộ libc khớp; nhảy đuôi được đánh dấu; mỗi nơi gọi một dòng (đếm lại được)
    r = GI.report(T, ['socket', 'connect', 'execve'], 't')
    assert '## socket: 2 nơi gọi từ 2 hàm' in r and 'CALL socket <- FUN_00001020 @0x1024' in r and 'CALL socket <- FUN_00001040 @0x1050 (nhảy đuôi)' in r, r
    assert '## connect: 1 nơi gọi từ 1 hàm' in r and 'CALL connect <- FUN_00001020 @0x1030' in r and '## không có hàm tên: execve' in r, r
    assert 'FUNC FUN_00001020 @0x1020 (không tên): socket, connect' in r and '## tổng: 2 hàm gọi' in r and r.count('\nCALL ') == 3, r
    # 2. theo địa chỉ: hồ sơ hàm chứa địa chỉ (ranh giới, nơi gọi, hàm nó gọi, chuỗi, lời gọi chưa giải); địa chỉ ngoài mọi hàm thì nói rõ, không đoán
    r = GI.report(T, ['0x1030', '0x1044', '0x5000'], 't')
    assert '## FUN_00001020 @0x1020-0x1040 (32 byte, tên tự đặt, hàm không tên): 2 nơi gọi từ 1 hàm' in r and 'CALL FUN_00001020 <- main @0x1004' in r, r
    assert 'CALLEE FUN_00001020 -> socket @0x1024' in r and 'STR FUN_00001020 @0x1028 "ringbuf: bind failed"' in r and 'UNRESOLVED FUN_00001040 @0x1060 CALL RAX' in r, r
    assert '## 0x5000: không nằm trong hàm nào Ghidra nhận ra' in r, r
    # 3. bộ mặc định theo loại binary; hàm có trong binary mà không ai gọi được gom riêng, không bị coi là "không có"
    r = GI.report(T, [], 't')
    assert '# bộ tên mặc định: libc' in r and 'có trong binary nhưng không thấy nơi gọi đã giải: popen' in r and 'popen' not in r.split('## không có hàm tên:')[1], r
    assert '# bộ tên mặc định: WinAPI' in GI.report(table('Portable_Executable_(PE)'), [], 't')
    assert '# bộ tên mặc định: Go và libc' in GI.report(table(extra_f=[('0x3000', '0x3010', 16, 'runtime.main', 'sym', 'func')]), [], 't')
    # 4. bảng bị cắt, bị sửa, sai dạng, hoặc không phải bảng: từ chối (không trả lời từ dữ liệu thiếu)
    for bad in ('\n'.join(T.splitlines()[:-3]) + '\n', T.replace('C\t0x1004', 'C\t0xZZ'), T.replace('\tcall\n', '\n', 1), 'xin chào\n', ''):
        try: GI.parse(bad); raise AssertionError('phải từ chối: ' + bad[:40])
        except ValueError: pass
    # 4b. gộp cạnh gọi do nguồn khác giải (MIPS PIC): dòng U của đúng nơi gọi được thay TẠI CHỖ (số dòng không đổi), cạnh khác nối cuối; bỏ cạnh trùng nơi gọi,
    #     đích hoặc hàm gọi không phải đầu hàm trong bảng, nơi gọi nằm ngoài thân hàm gọi; dòng đầu cập nhật đúng số đếm và ghi nguồn
    edges = [(0x1060, 0x1040, 0x2020), (0x1048, 0x1040, 0x1020), (0x1004, 0x1000, 0x2020), (0x1068, 0x1040, 0x9999), (0x1070, 0x1044, 0x2020), (0x1090, 0x1040, 0x2020)]
    M, n = GI.merge(T, edges, 'pic'); XM = GI.parse(M); TL, ML = T.splitlines(), M.splitlines()
    assert n == 2 and len(XM['C']) == 7 and len(XM['U']) == 0 and len(ML) == len(TL) + 1, (n, M)
    k = next(i for i, l in enumerate(TL) if l.startswith('U\t')); assert ML[k] == 'C\t0x1060\t0x1040\tFUN_00001040\t0x2020\tpopen\tpic' and ML[-1].startswith('C\t0x1048\t'), ML
    assert all(a == b for i, (a, b) in enumerate(zip(TL, ML)) if i not in (0, k)) and 'cạnh gọi=7 gián tiếp CHƯA giải=0' in ML[0] and 'bổ sung pic=+2 cạnh (trong đó 1 thay dòng U)' in ML[0], ML[0]
    r = GI.report(M, ['popen', '0x1020'], 't')
    assert 'CALL popen <- FUN_00001040 @0x1060 (đích do static/mipspic giải qua GOT, không phải Ghidra)' in r and 'CALL FUN_00001020 <- FUN_00001040 @0x1048 (đích do static/mipspic' in r, r
    assert GI.merge(T, [(0x1004, 0x1000, 0x2020)], 'pic') == (T, 0) and GI.merge(M, edges, 'pic')[1] == 0   # không có gì mới: giữ nguyên; gộp lần hai không thêm
    # 5. lệnh index: lần đầu gọi Ghidra (giả) và ghi evidence index_<tag>.txt; lần sau tra từ bảng, không gọi lại; truy vấn khác nhau ra file khác nhau
    c = tempfile.mkdtemp(prefix='rea-index-'); calls = []
    try:
        os.makedirs(os.path.join(c, 'work', 'sample')); sp = os.path.join(c, 'work', 'sample', 't.bin'); open(sp, 'wb').write(b'\x00' * 64)
        def fake(case, f, tag, post): calls.append(post); open(post[1], 'w', encoding='utf-8').write(T); return 0, 'log'
        real_run, real_gh = flow.ghidra_run, flow.CFG.GHIDRA; flow.ghidra_run = fake; flow.CFG.GHIDRA = '/khong/co'
        def run(*q):
            b = io.StringIO()
            with contextlib.redirect_stdout(b): flow.index_cmd(c, sp, list(q))
            return b.getvalue()
        try:
            o = run(); ev = os.path.join(c, 'report', 'evidence')
            assert len(calls) == 1 and calls[0][0] == 'ExportIndex.java' and calls[0][2] == '0x0' and os.path.isfile(os.path.join(ev, 'index_t_bin.txt')) and '## socket: 2 nơi gọi' in o, o
            o = run('0x1030'); o2 = run('socket')
            assert len(calls) == 1 and 'FUN_00001020 @0x1020-0x1040' in o and len([x for x in os.listdir(ev) if x.startswith('index_t_bin_calls')]) == 3, os.listdir(ev)
            # bảng trong evidence bị sửa tay: báo lỗi, không trả lời
            open(os.path.join(ev, 'index_t_bin.txt'), 'a').write('F\t0x9000\n')
            try: run('socket'); raise AssertionError('phải từ chối bảng bị sửa')
            except SystemExit as e: assert 'sai dạng' in str(e) or 'bị cắt' in str(e), e
            # chưa có bảng và không có Ghidra: báo cần Ghidra, không tạo evidence rỗng
            os.remove(os.path.join(ev, 'index_t_bin.txt')); flow.CFG.GHIDRA = ''
            try: run(); raise AssertionError('phải báo thiếu Ghidra')
            except SystemExit as e: assert 'GHIDRA_INSTALL_DIR' in str(e), e
            assert not os.path.exists(os.path.join(ev, 'index_t_bin.txt'))
            # Ghidra chạy lỗi hoặc xuất bảng hỏng: không ghi evidence
            flow.CFG.GHIDRA = '/khong/co'; flow.ghidra_run = lambda case, f, tag, post: (1, os.path.join(c, 'log'))
            try: run(); raise AssertionError('phải báo Ghidra lỗi')
            except SystemExit as e: assert 'Ghidra lỗi' in str(e), e
            flow.ghidra_run = lambda case, f, tag, post: (open(post[1], 'w').write('# index hỏng\n') and 0, 'log')
            try: run(); raise AssertionError('phải từ chối bảng hỏng')
            except SystemExit as e: assert 'không dùng được' in str(e), e
            assert not os.path.exists(os.path.join(ev, 'index_t_bin.txt'))
        finally: flow.ghidra_run, flow.CFG.GHIDRA = real_run, real_gh
    finally: shutil.rmtree(c, ignore_errors=True)
    print('OK check_index')

if __name__ == '__main__': main()
