#!/usr/bin/env python3
"""Test lint nhắc trước lượt phản biện: con số đếm và fact độ phủ không kèm recompute chỉ là cảnh báo khi ghi, không vào lớp máy của cổng.
Dữ liệu tổng hợp.
Chạy: python3 tests/check_precheck.py
"""
import os, sys, tempfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, '..')))
import case as C, review as R

def mkcase():
    c = tempfile.mkdtemp(prefix='rea-precheck-'); ev = os.path.join(c, 'report', 'evidence'); os.makedirs(ev)
    open(os.path.join(ev, 's.txt'), 'w').write('noi dung day du\n' + ''.join(f'ham_{i} goi socket\n' for i in range(25)))
    return c
def checks(c, **f): return {i['check']: i['level'] for i in C.lint_fact(c, dict(dict(id='x', kind='string', src='S', evidence='report/evidence/s.txt', status='active', note=''), **f))}

def main():
    # 1. bộ nhận cụm đếm: có và không (phản ví dụ: số nhỏ, số hiệu cổng, phiên bản, phân số, địa chỉ, tên có số, kích thước)
    for v, want in (('đã duyệt 25 hàm chứa socket', ['25 hàm']), ('0x10570 có 3 nơi gọi', ['3 nơi gọi']), ('đếm 25.400 lệnh call', ['25400 lệnh']), ('492 hàm, 114 không tên', ['492 hàm']),
                    ('gọi 2 hàm', []), ('port 8080 host a.example', []), ('cổng 443 host nội bộ', []), ('TLS 1.3 lệnh ping', []), ('đọc 4/5 chuỗi', []),
                    ('sub_25 hàm xử lý', []), ('khóa XOR dài 16 byte', []), ('bản v1.2.3 file x', []), ('IPv4 10.0.0.5 host x', [])):
        assert C.counted(v) == want, (v, C.counted(v))
    c = mkcase()
    try:
        # 2. lint: con số đếm không recompute -> warn (không phải fail); có recompute, hoặc hypothesis, hoặc dec_coverage thì không nhắc
        r = checks(c, value='đã duyệt 25 hàm gọi socket'); assert r.get('count_no_recompute') == 'warn', r
        r = checks(c, value='đã duyệt 25 hàm gọi socket', recompute='count ^ham_ report/evidence/s.txt = 25'); assert 'count_no_recompute' not in r and 'recompute' not in r, r
        assert 'count_no_recompute' not in checks(c, value='đã duyệt 25 hàm gọi socket', status='hypothesis')
        assert 'count_no_recompute' not in checks(c, value='noi dung day du')
        # 3. fact coverage active không recompute -> warn riêng; có recompute thì không
        r = checks(c, kind='coverage', value='noi dung day du'); assert r.get('coverage_no_recompute') == 'warn' and 'count_no_recompute' not in r, r
        assert 'coverage_no_recompute' not in checks(c, kind='coverage', value='đã duyệt 25 hàm', recompute='count ^ham_ report/evidence/s.txt = 25')
        assert 'coverage_no_recompute' not in checks(c, kind='coverage', value='noi dung day du', status='hypothesis')
        # 4. cảnh báo mới không vào lớp máy của cổng (không đổi verdict, không cần đổi REVIEW_RULE_VERSION)
        C.add(c, id='f1', kind='coverage', value='đã duyệt 25 hàm gọi socket', src='S', evidence='report/evidence/s.txt')
        assert not [i for i in R.mech(c) if i['check'] in ('count_no_recompute', 'coverage_no_recompute')]
    finally: shutil.rmtree(c, ignore_errors=True)
    print('OK check_precheck')

if __name__ == '__main__': main()
