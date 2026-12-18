import java.sql.*;
import javax.servlet.http.*;

public class Test {
    public void getUser(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, id);
        ResultSet rs = ps.executeQuery();
    }

    public int add(int a, int b) {
        return a + b;
    }
}
