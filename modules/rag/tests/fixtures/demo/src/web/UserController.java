package demo.web;

public class UserController {
    private UserDao dao;

    public String login(Request request) {
        String name = request.getParameter("name");
        User u = dao.findUser(name);
        return u.toString();
    }
}
