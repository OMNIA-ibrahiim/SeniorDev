package demo.dao;

import java.sql.*;

public class UserDao {
    private Connection conn;

    public UserDao(Connection conn) {
        this.conn = conn;
    }

    public User findUser(String name) throws SQLException {
        Statement stmt = conn.createStatement();
        String sql = "SELECT * FROM users WHERE name='" + name + "'";
        ResultSet rs = stmt.executeQuery(sql);
        return map(rs);
    }

    private User map(ResultSet rs) throws SQLException {
        return new User(rs.getString("name"));
    }
}
