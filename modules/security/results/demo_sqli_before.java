import java.sql.*;
import javax.servlet.http.*;

public class Test {
    public void getUser(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
    }

    public int add(int a, int b) {
        return a + b;
    }
}
