package io.huntkit.burp;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.nio.file.Path;
import java.util.function.BiConsumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

/** The "HuntKit" suite tab: connection settings, live forwarding switch, counters. */
final class HuntKitTab extends JPanel {
    private static final long serialVersionUID = 1L;
    private final JTextField url = new JTextField("http://127.0.0.1:8765", 28);
    private final JPasswordField token = new JPasswordField(28);
    private final JLabel program = new JLabel("-");
    private final JLabel status = new JLabel("not connected");
    private final JLabel counters = new JLabel(" ");
    private final JLabel draftStatus = new JLabel("approve drafts with `huntkit godmode drafts approve`");
    final JCheckBox live = new JCheckBox("Forward in-scope proxy traffic as it happens");

    HuntKitTab(BridgeClient client, Forwarder forwarder, Drafts drafts,
               BiConsumer<String, String> savePrefs) {
        super(new BorderLayout());
        JPanel form = new JPanel(new GridBagLayout());
        form.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(4, 4, 4, 4);
        c.anchor = GridBagConstraints.WEST;

        int row = 0;
        row = addRow(form, c, row, "Bridge URL", url);
        row = addRow(form, c, row, "Token", token);
        row = addRow(form, c, row, "Program", program);

        JButton load = new JButton("Load session");
        JButton test = new JButton("Connect");
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        buttons.add(load);
        buttons.add(test);
        row = addRow(form, c, row, "", buttons);
        row = addRow(form, c, row, "", live);
        row = addRow(form, c, row, "Status", status);
        row = addRow(form, c, row, "Sent", counters);

        JButton fetch = new JButton("Fetch drafts");
        JPanel draftRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        draftRow.add(fetch);
        draftRow.add(draftStatus);
        addRow(form, c, row, "Repeater", draftRow);
        fetch.addActionListener(e -> fetchDrafts(drafts));
        add(form, BorderLayout.NORTH);

        load.addActionListener(e -> {
            try {
                SessionFile s = SessionFile.load(SessionFile.defaultPath());
                url.setText(s.url());
                token.setText(s.token());
                program.setText(s.program());
                connect(client, savePrefs);
            } catch (Exception ex) {
                status.setText("no session: start `huntkit godmode bridge serve` (" + ex.getMessage() + ")");
            }
        });
        test.addActionListener(e -> connect(client, savePrefs));

        new Timer(1000, e -> {
            long oos = forwarder.outOfScope.get();
            String hint;
            if (!forwarder.lastError().isEmpty()) {
                hint = " (" + forwarder.lastError() + ")";
            } else if (oos > 0 && forwarder.sent.get() == 0 && live.isSelected()) {
                hint = " (all out of Burp's scope: add the target in Target > Scope)";
            } else {
                hint = "";
            }
            counters.setText(String.format(
                    "%d sent, %d added, %d pending, %d dropped, %d failed, %d out of scope%s",
                    forwarder.sent.get(), forwarder.added.get(), forwarder.pending(),
                    forwarder.dropped.get(), forwarder.failed.get(), oos, hint));
        }).start();
    }

    void restore(String savedUrl) {
        if (savedUrl != null && !savedUrl.isBlank()) {
            url.setText(savedUrl);
        }
    }

    private void fetchDrafts(Drafts drafts) {
        draftStatus.setText("fetching...");
        new Thread(() -> {
            String msg;
            try {
                int n = drafts.fetchAll();
                msg = n == 0 ? "no approved drafts" : n + " draft(s) opened in Repeater";
            } catch (Exception ex) {
                msg = "error: " + ex.getMessage();
            }
            String finalMsg = msg;
            SwingUtilities.invokeLater(() -> draftStatus.setText(finalMsg));
        }, "huntkit-drafts").start();
    }

    private void connect(BridgeClient client, BiConsumer<String, String> savePrefs) {
        String u = url.getText();
        String t = new String(token.getPassword());
        status.setText("connecting...");
        new Thread(() -> {
            String msg;
            try {
                client.configure(u, t);
                String session = client.session();
                String p = Json.stringField(session, "program");
                SwingUtilities.invokeLater(() -> program.setText(p == null ? "-" : p));
                savePrefs.accept(u, "");
                msg = "connected";
            } catch (Exception ex) {
                msg = "error: " + ex.getMessage();
            }
            String finalMsg = msg;
            SwingUtilities.invokeLater(() -> status.setText(finalMsg));
        }, "huntkit-connect").start();
    }

    private static int addRow(JPanel form, GridBagConstraints c, int row, String label,
                              java.awt.Component field) {
        c.gridy = row;
        c.gridx = 0;
        form.add(new JLabel(label), c);
        c.gridx = 1;
        form.add(field, c);
        return row + 1;
    }

    static Path sessionPath() {
        return SessionFile.defaultPath();
    }
}
