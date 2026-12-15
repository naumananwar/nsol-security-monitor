# Reply to the WordPress.org plugin review (wardline-security / 8 Dec 26)

Upload `dist/nsol-security-monitor-1.0.0.zip` from your plugin's page first, then reply to the review email with the text below. The reviewers asked for a short reply that does not list every change.

---

Hello,

Thank you for the review. I have uploaded a corrected version.

To avoid any trademark concern, I renamed the plugin to "NSOL Security Monitor". Please change the slug to: nsol-security-monitor

NSOL is my own brand: I publish under it as an individual developer (Nauman Anwar, profile naumananwar), and my other plugins use the same name.

All the issues in your email are fixed. I would like to clarify two points:

1. WP_PLUGIN_DIR, WP_CONTENT_DIR and ABSPATH are used only as scan roots. The plugin is a malware scanner and file integrity monitor, so it must read the folders where WordPress, plugins and themes are installed. It no longer writes to any of them. Its own data is stored in wp-content/uploads/nsol-security-monitor/.

2. The wp_ajax_nopriv_ endpoints are loopback requests that the site sends to itself to continue background scans. They have no logged-in user, so they cannot use a nonce. Instead they are authenticated with a random 40-character secret stored in the database and compared with hash_equals(). Requests without that secret are refused with HTTP 403 before any work is done.

Best regards,
Nauman Anwar
