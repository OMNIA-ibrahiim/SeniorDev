package demo.service;

import demo.dao.UserDao;
import java.sql.SQLException;

public class UserService {
    private final UserDao dao;

    public UserService(UserDao dao) {
        this.dao = dao;
    }

    public String lookup(String name) throws SQLException {
        return dao.findEmail(name);
    }
}
