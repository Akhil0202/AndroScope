// Test cases for webview-ssl-error.yml. Run: semgrep --test rules
class Always extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ruleid: webview-ssl-error-proceed
        handler.proceed();
    }
}

class Sometimes extends WebViewClient {
    public void onReceivedSslError(WebView webView, SslErrorHandler sslErrorHandler, SslError sslError) {
        if (sslError.getPrimaryError() == 3) {
            // ruleid: webview-ssl-error-proceed
            sslErrorHandler.proceed();
        } else {
            sslErrorHandler.cancel();
        }
    }
}

class Safe extends WebViewClient {
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ok: webview-ssl-error-proceed
        handler.cancel();
    }
}

class Unrelated extends WebViewClient {
    public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
        // ok: webview-ssl-error-proceed
        handler.proceed("user", "pass");
    }
}
