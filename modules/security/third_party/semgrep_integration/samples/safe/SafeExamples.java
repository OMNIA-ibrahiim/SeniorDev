import java.io.File;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.text.StringEscapeUtils;

public class SafeExamples {

    // SQL: bound parameter, query text is a constant
    public void findUserSafe(Connection connection, String username) throws Exception {
        PreparedStatement ps = connection.prepareStatement("SELECT * FROM users WHERE username = ?");
        ps.setString(1, username);
        ps.executeQuery();
    }

    // SQL: constant query, no user input at all
    public void countUsers(Connection connection) throws Exception {
        Statement st = connection.createStatement();
        st.executeQuery("SELECT COUNT(*) FROM users");
    }

    // Command: constant command
    public void listDir() throws Exception {
        Runtime.getRuntime().exec("ls -l");
    }

    // Path: user input reduced to a plain file name
    public File openUpload(String filename) {
        return new File("uploads", FilenameUtils.getName(filename));
    }

    // Path: constant only
    public File openConfig() {
        return new File("config", "app.properties");
    }

    // XSS: output is HTML-escaped
    public void showNameSafe(String name, PrintWriter out) {
        out.println("Hello " + StringEscapeUtils.escapeHtml4(name));
    }

    // XSS: constant output
    public void hello(PrintWriter out) {
        out.println("Hello world");
    }
}
