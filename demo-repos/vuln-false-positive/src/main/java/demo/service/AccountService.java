package demo.service;

import demo.dao.AccountDao;
import java.sql.SQLException;

public class AccountService {
    private final AccountDao dao;

    public AccountService(AccountDao dao) {
        this.dao = dao;
    }

    public String nameOf(int id) throws SQLException {
        return dao.findName(id);
    }
}
