package demo.service;

import demo.dao.ReportDao;
import java.sql.SQLException;
import java.util.List;

public class ReportService {
    private final ReportDao dao;

    public ReportService(ReportDao dao) {
        this.dao = dao;
    }

    public List<String> userList(String sortBy) throws SQLException {
        return dao.listUsers(sortBy);
    }
}
