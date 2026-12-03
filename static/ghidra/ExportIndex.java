// Xuất "bảng chương trình" sau MỘT lượt phân tích: mọi hàm (kể cả hàm không tên) kèm ranh giới, mọi cạnh gọi, chuỗi theo hàm, lời gọi gián tiếp chưa giải.
// tools/flow.py index dùng script này; static/gindex.py đọc kết quả. Mỗi dòng một bản ghi, các trường cách nhau bằng TAB:
//   F  đầu  cuối(không gồm)  số_byte  tên  nguồn_tên(sym|auto|imp)  loại(func|thunk|ext)
//   C  nơi_gọi  đầu_hàm_gọi  tên_hàm_gọi  đích  tên_đích  kiểu(call|tail)
//   U  nơi_gọi  đầu_hàm_gọi  tên_hàm_gọi  lệnh            (call/jump tính toán, Ghidra không giải được đích)
//   S  đầu_hàm  tên_hàm  nơi_dùng  địa_chỉ_chuỗi  "chuỗi"
// Tham số: OUTFILE DELTA_HEX. Địa chỉ in ra = địa chỉ Ghidra - DELTA (ELF PIE: Ghidra dời ảnh; trừ đi để khớp địa chỉ ảo của readelf).
//@category REA
import ghidra.app.script.GhidraScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

public class ExportIndex extends GhidraScript {
    long delta;
    String h(Address a) { return a.isMemoryAddress() ? "0x" + Long.toHexString(a.getOffset() - delta) : a.toString(); }
    String nm(Function f) {   // tên kèm namespace (Net::connect khác connect của libc); hàm ngoài (<EXTERNAL>::connect) và không gian toàn cục thì chỉ còn tên
        String n = f.getName(true);
        if (delta != 0 && n.startsWith("FUN_") && f.getSymbol().getSource() == SourceType.DEFAULT) n = "sub_" + Long.toHexString(f.getEntryPoint().getOffset() - delta);   // tên tự đặt của Ghidra mang địa chỉ đã dời: đổi theo địa chỉ ảo của file cho khớp các cột địa chỉ
        if (n.startsWith("<EXTERNAL>::")) n = n.substring(12);
        return clean(n);
    }
    // Bảng đọc theo DÒNG và theo cột TAB: mọi ký tự điều khiển và ký tự ngắt dòng của Unicode (U+0085, U+2028, U+2029…) trong tên/lệnh lấy từ mẫu
    // đổi thành \\uXXXX, để một tên hay chuỗi không cắt đôi được một dòng của bảng (phía Python splitlines() tách ở cả các ký tự đó).
    boolean brk(char c) { return c < 32 || (c >= 0x7f && c < 0xa0) || c == 0x2028 || c == 0x2029; }
    String clean(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) { char c = s.charAt(i); if (brk(c)) b.append(String.format("\\u%04x", (int) c)); else b.append(c); }
        return b.toString();
    }
    String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && i < 160; i++) {
            char c = s.charAt(i);
            if (c == '\\') b.append("\\\\"); else if (c == '"') b.append("\\\""); else if (c == '\n') b.append("\\n"); else if (c == '\r') b.append("\\r");
            else if (c == '\t') b.append("\\t"); else if (c < 32 || c == 127) b.append(String.format("\\x%02x", (int) c)); else if (brk(c)) b.append(String.format("\\u%04x", (int) c)); else b.append(c);
        }
        return b.toString();
    }
    Function real(Function f) { return f != null && f.isThunk() ? f.getThunkedFunction(true) : f; }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        delta = a.length > 1 ? Long.decode(a[1]) : 0;
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing ls = currentProgram.getListing();
        int nf = 0, nc = 0, nu = 0, ns = 0, unnamed = 0;
        StringBuilder body = new StringBuilder();
        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            if (f.isExternal()) continue;
            nf++;
            boolean auto = f.getSymbol().getSource() == SourceType.DEFAULT;
            if (auto && !f.isThunk()) unnamed++;
            Address end = f.getBody().getMaxAddress();
            body.append("F\t").append(h(f.getEntryPoint())).append('\t').append(h(end.add(1))).append('\t').append(f.getBody().getNumAddresses()).append('\t').append(nm(f)).append('\t')
                .append(auto ? "auto" : f.getSymbol().getSource() == SourceType.IMPORTED ? "sym" : "sym").append('\t').append(f.isThunk() ? "thunk" : "func").append('\n');
            if (f.isThunk()) continue;   // thunk (stub PLT) chỉ chuyển tiếp: lời gọi tới nó đã được quy về hàm thật ở dòng C của bên gọi
            for (Instruction in : ls.getInstructions(f.getBody(), true)) {
                FlowType ft = in.getFlowType();
                boolean resolved = false;
                for (Reference r : in.getReferencesFrom()) {
                    Address to = r.getToAddress();
                    if (r.getReferenceType().isCall() || (r.getReferenceType().isJump() && to.isMemoryAddress() && !f.getBody().contains(to))) {
                        Function t = fm.getFunctionAt(to);
                        if (t == null && r.getReferenceType().isJump()) continue;   // nhảy ra ngoài thân hàm nhưng không tới đầu hàm nào: không phải nhảy đuôi
                        Function rt = real(t);
                        body.append("C\t").append(h(in.getAddress())).append('\t').append(h(f.getEntryPoint())).append('\t').append(nm(f)).append('\t')
                            .append(rt != null && !rt.isExternal() ? h(rt.getEntryPoint()) : h(to)).append('\t').append(rt != null ? nm(rt) : "?").append('\t')
                            .append(r.getReferenceType().isCall() ? "call" : "tail").append('\n');
                        nc++; resolved = true;
                    } else if (r.getReferenceType().isData() && to.isMemoryAddress()) {
                        Data d = ls.getDataContaining(to);
                        if (d != null && d.hasStringValue() && d.getValue() != null) {
                            String s = d.getValue().toString();
                            long off = to.subtract(d.getAddress());   // tham chiếu vào giữa một chuỗi (hai chuỗi liền nhau bị gộp): lấy từ đúng vị trí được trỏ
                            if (off > 0 && off < s.length() && d.getLength() <= s.length() + 1) s = s.substring((int) off);
                            if (s.length() >= 3) {
                                body.append("S\t").append(h(f.getEntryPoint())).append('\t').append(nm(f)).append('\t').append(h(in.getAddress())).append('\t').append(h(to)).append("\t\"").append(esc(s)).append("\"\n");
                                ns++;
                            }
                        }
                    }
                }
                if (!resolved && ft.isComputed() && (ft.isCall() || ft.isJump()) && !(ft.isJump() && in.getReferencesFrom().length > 0)) {
                    if (ft.isCall() || in.getReferencesFrom().length == 0) {   // jump tính toán có tham chiếu là bảng nhảy (switch) đã giải: không tính
                        body.append("U\t").append(h(in.getAddress())).append('\t').append(h(f.getEntryPoint())).append('\t').append(nm(f)).append('\t').append(clean(in.toString().replace('\t', ' '))).append('\n');
                        nu++;
                    }
                }
            }
        }
        try (PrintWriter w = new PrintWriter(a[0], StandardCharsets.UTF_8)) {
            w.println("# index " + clean(currentProgram.getName()) + ": engine=Ghidra " + Application.getApplicationVersion() + " định dạng=" + (currentProgram.getExecutableFormat() + "").replace(' ', '_') + " ngôn ngữ=" + currentProgram.getLanguageID()
                + " hàm=" + nf + " (không tên=" + unnamed + ") cạnh gọi=" + nc + " gián tiếp CHƯA giải=" + nu + " chuỗi theo hàm=" + ns + " delta=0x" + Long.toHexString(delta));
            w.println("# giới hạn: chỉ có lời gọi mà Ghidra giải được đích; dòng U là call/jump tính toán chưa giải (con trỏ hàm, bảng ảo); mã Ghidra không nhận ra là hàm thì không có trong bảng.");
            w.println("# \"không thấy nơi gọi\" KHÔNG chứng minh mẫu không dùng hàm đó khi còn dòng U hoặc vùng mã chưa thành hàm.");
            w.print(body);
        }
    }
}
