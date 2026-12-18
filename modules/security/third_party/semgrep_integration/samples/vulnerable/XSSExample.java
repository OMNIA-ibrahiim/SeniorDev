
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class XSSExample {

    public void showName(HttpServletRequest request,
                         HttpServletResponse response)
            throws Exception {

        String name = request.getParameter("name");

        response.getWriter().write("Hello " + name);
    }
}
