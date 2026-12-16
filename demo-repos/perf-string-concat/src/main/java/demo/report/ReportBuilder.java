package demo.report;

import java.util.List;

public class ReportBuilder {
    public String build(List<String> lines) {
        String out = "";
        for (String line : lines) {
            out += line + "\n";
        }
        return out;
    }
}
