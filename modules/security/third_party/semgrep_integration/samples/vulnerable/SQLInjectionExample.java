
import java.sql.Connection;
import java.sql.Statement;

public class SQLInjectionExample {

    public void findUser(Connection connection, String username)
            throws Exception {

        Statement statement = connection.createStatement();

        String query = "SELECT * FROM users WHERE username = '"
                + username + "'";

        statement.executeQuery(query);
    }
}
