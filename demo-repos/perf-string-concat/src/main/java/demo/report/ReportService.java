package demo.report;

import java.util.List;

public class ReportService {
    private final ReportBuilder builder = new ReportBuilder();

    public String render(List<String> lines) {
        return builder.build(lines);
    }
}
