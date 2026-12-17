package demo.web;

public class CommentPage {
    public String render(String author, String body) {
        return "<div class=\"comment\"><b>" + author + "</b><p>" + body + "</p></div>";
    }
}
