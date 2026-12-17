package demo.web;

public class CommentController {
    private final CommentPage page = new CommentPage();

    public String post(String author, String body) {
        return page.render(author, body);
    }
}
