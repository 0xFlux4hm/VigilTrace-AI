package dev.agent.burp.ui;

import java.awt.Color;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.ArrayDeque;
import java.util.Deque;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import dev.agent.burp.BridgeConfig;

/**
 * The "AI Agent Bridge" tab in Burp: token, bind address, port and rate, the live state, a one-click setup
 * export, a self health check and the tail of the request log. It answers the operator's actual question —
 * "is the bridge working, and what is it doing?" — without opening Burp's event log. It holds no Burp types,
 * so it can be built and exercised on a headless JVM; {@code AgentExtension} supplies the listener that
 * persists and applies the settings, runs the health check and feeds the activity tail.
 */
public final class SettingsPanel {
    /** What the panel needs from its host. */
    public interface Listener {
        /** Applies edited settings. Returns {@code null} when the bridge restarted, else the problem text. */
        String apply(String token, String bind, String port, String rate);

        /** A fresh token to put into the token field. */
        String newToken();

        /** Probes the running bridge's GET /health with the active token. Never throws. */
        String healthCheck();
    }

    private static final int ACTIVITY_LINES = 10;
    private static final int HINT_WIDTH = 250;
    private static final Color STATE_OK = new Color(27, 122, 62);
    private static final Color STATE_BAD = new Color(160, 34, 34);

    private final Listener listener;
    private final JPanel root = new JPanel(new GridBagLayout());
    private final JPasswordField tokenField = new JPasswordField(30);
    private final JCheckBox showToken = new JCheckBox("Show");
    private final JLabel tokenNote = new JLabel(" ");
    private final JTextField bindField = new JTextField(12);
    private final JTextField portField = new JTextField(8);
    private final JTextField rateField = new JTextField(8);
    private final JButton applyButton = new JButton("Apply and restart bridge");
    private final JButton generateButton = new JButton("Generate token");
    private final JButton copyButton = new JButton("Copy setup commands");
    private final JButton healthButton = new JButton("Test connection");
    private final JLabel stateLabel = new JLabel(" ");
    private final JTextArea status = new JTextArea(8, 58);
    private final JTextArea activity = new JTextArea(6, 58);
    private final Deque<String> activityLines = new ArrayDeque<>(ACTIVITY_LINES);

    /** Rows are (label, field, hint); empty hints produce no filler label. */
    public SettingsPanel(Listener listener) {
        this.listener = listener;
        root.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        int row = 0;
        row = tokenRow(row);
        row = addRow(row, "Bind address", bindField, "127.0.0.1 keeps the bridge on this machine.");
        row = addRow(row, "Port", portField, "Default 8787.");
        row = addRow(row, "Rate limit (req/s)", rateField, "Applies to every request the bridge sends. Default 2.");
        row = buttonsRow(row);
        row = stateRow(row);
        row = textAreaRow(row, "Status", status);
        row = textAreaRow(row, "Bridge activity (last " + ACTIVITY_LINES + ")", activity);

        showToken.addActionListener(e -> tokenField.setEchoChar(showToken.isSelected() ? (char) 0 : '*'));
        generateButton.addActionListener(e -> {
            tokenField.setText(listener.newToken());
            tokenNote.setText("Generated — press 'Apply and restart bridge' to save and use it.");
        });
        copyButton.addActionListener(e -> copySetup());
        healthButton.addActionListener(e -> showHealth(listener.healthCheck()));
        applyButton.addActionListener(e -> apply());
        stopped("Not started.");
        noteActivity("no bridge requests yet");
    }

    private int tokenRow(int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.anchor = GridBagConstraints.LINE_END;
        c.insets = new Insets(3, 0, 3, 8);
        root.add(new JLabel("Bridge token"), c);
        JPanel field = new JPanel();
        field.setLayout(new BoxLayout(field, BoxLayout.X_AXIS));
        field.add(tokenField);
        field.add(Box.createHorizontalStrut(6));
        field.add(showToken);
        field.add(Box.createHorizontalStrut(6));
        field.add(generateButton);
        c.gridx = 1;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1.0;
        root.add(field, c);
        c.gridx = 0;
        c.gridy = y + 1;
        c.gridwidth = 2;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.NONE;
        c.weightx = 0.0;
        tokenNote.setFont(tokenNote.getFont().deriveFont(Font.PLAIN, tokenNote.getFont().getSize2D() - 1f));
        root.add(tokenNote, c);
        return y + 2;
    }

    private int addRow(int y, String label, JComponent field, String hint) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.anchor = GridBagConstraints.LINE_END;
        c.insets = new Insets(3, 0, 3, 8);
        root.add(new JLabel(label), c);
        c.gridx = 1;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weightx = 1.0;
        root.add(field, c);
        if (hint != null && !hint.isEmpty()) {
            field.setToolTipText(hint);            // plain text — no markup anywhere
            c.gridx = 2;
            c.fill = GridBagConstraints.NONE;
            c.weightx = 0.0;
            root.add(hintComponent(hint), c);
        }
        return y + 1;
    }

    /** One hint as a PLAIN-TEXT, word-wrapped label of a fixed column width.
     *  Burp's bundled JRE rendered Swing HTML markup as raw text — the operator
     *  saw literal {@code <html><body …>} beside every field, and the unwrapped
     *  line pushed the Apply button off the window. Hints therefore never rely
     *  on HTML: the same words in every runtime, wrapped at {@value #HINT_WIDTH}px,
     *  and the same text doubles as the field's tooltip. */
    public static JComponent hintComponent(String hint) {
        JTextArea area = new JTextArea(hint);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setEditable(false);
        area.setFocusable(false);
        area.setOpaque(false);
        area.setFont(area.getFont().deriveFont(Font.PLAIN, area.getFont().getSize2D() - 1f));
        area.setForeground(area.getForeground().darker());
        area.setBorder(BorderFactory.createEmptyBorder());
        area.setSize(HINT_WIDTH, Integer.MAX_VALUE);          // lay out at the column width
        area.setPreferredSize(new java.awt.Dimension(
                HINT_WIDTH, Math.max(16, area.getPreferredSize().height)));
        return area;
    }

    private int buttonsRow(int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.anchor = GridBagConstraints.LINE_END;
        c.insets = new Insets(6, 0, 3, 8);
        root.add(new JLabel(" "), c);
        JPanel row = new JPanel();
        row.setLayout(new BoxLayout(row, BoxLayout.X_AXIS));
        row.add(applyButton);
        row.add(Box.createHorizontalStrut(8));
        row.add(healthButton);
        row.add(Box.createHorizontalStrut(8));
        row.add(copyButton);
        c.gridx = 1;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.NONE;
        c.weightx = 0.0;
        root.add(row, c);
        return y + 1;
    }

    private int stateRow(int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.anchor = GridBagConstraints.LINE_END;
        c.insets = new Insets(8, 0, 3, 8);
        root.add(new JLabel("State"), c);
        stateLabel.setFont(stateLabel.getFont().deriveFont(Font.BOLD, stateLabel.getFont().getSize2D() + 1f));
        c.gridx = 1;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.NONE;
        c.weightx = 0.0;
        root.add(stateLabel, c);
        return y + 1;
    }

    private int textAreaRow(int y, String label, JTextArea area) {
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, area.getFont().getSize()));
        area.setEditable(false);
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.gridy = y;
        c.anchor = GridBagConstraints.LINE_END;
        c.insets = new Insets(6, 0, 3, 8);
        root.add(new JLabel(label), c);
        c.gridx = 1;
        c.anchor = GridBagConstraints.LINE_START;
        c.fill = GridBagConstraints.BOTH;
        c.weightx = 1.0;
        c.weighty = "Status".equals(label) ? 1.0 : 0.6;
        JScrollPane scroll = new JScrollPane(area);
        scroll.setPreferredSize(new java.awt.Dimension(560, "Status".equals(label) ? 130 : 100));
        root.add(scroll, c);
        return y + 1;
    }

    public JComponent component() {
        return root;
    }

    /** Fills the fields from the active configuration; a token from the environment is never rendered. */
    public void load(BridgeConfig config) {
        if ("settings".equals(config.tokenSource) && config.token != null) {
            tokenField.setText(config.token);
            tokenNote.setText("Saved in this Burp profile. The MCP server needs the same value in BURP_BRIDGE_TOKEN.");
        } else {
            tokenField.setText("");
            tokenNote.setText(config.token == null
                    ? "No token yet — Generate one, or set BURP_BRIDGE_TOKEN for the MCP server."
                    : "The active token comes from " + config.tokenSource + " and is not shown here.");
        }
        bindField.setText(config.bindAddress == null ? "" : config.bindAddress);
        portField.setText(String.valueOf(config.port));
        rateField.setText(config.permitsPerSecond == Math.rint(config.permitsPerSecond)
                ? String.valueOf((long) config.permitsPerSecond) : String.valueOf(config.permitsPerSecond));
    }

    public void running(String uri, int toolCount, String instance, boolean loopbackOnly) {
        state("RUNNING", STATE_OK);
        status.setText("The bridge is listening on " + uri + " (" + toolCount + " tools).\n"
                + "Instance " + instance + " — its traffic counters live until Burp or the extension is restarted.\n\n"
                + setupCommands(uri) + "\n"
                + "Test connection below proves the socket and the token; the activity tail shows every request.\n"
                + (loopbackOnly ? "" : "WARNING: the bridge can be reached from other machines. "
                        + "Anyone holding the token can send requests through Burp.\n")
                + "Check: curl -s -H \"Authorization: Bearer <token>\" " + uri + "/health");
        setCaretTop(status);
    }

    public void stopped(String reason) {
        state("NOT RUNNING", STATE_BAD);
        status.setText(reason + "\nNo socket is open and no request can be sent until a valid token is configured.\n"
                + "Fill in the token above and press 'Apply and restart bridge'.");
        setCaretTop(status);
    }

    public void failed(String message) {
        state("FAILED", STATE_BAD);
        status.setText(message);
        setCaretTop(status);
    }

    /** One bridge request line: recorded synchronously (thread-safe), the Swing text refreshed on the
     *  event thread — bridge worker threads call this, never the EDT. */
    public void logActivity(String line) {
        noteActivity(line);
        if (SwingUtilities.isEventDispatchThread()) {
            refreshActivityText();
        } else {
            SwingUtilities.invokeLater(this::refreshActivityText);
        }
    }

    private void refreshActivityText() {
        activity.setText(activityTail());
        activity.setCaretPosition(activity.getDocument().getLength());
    }

    /** The exact environment the MCP server needs, also shown in the status area so it is copyable by hand. */
    public String setupCommands() {
        return setupCommands(currentUri());
    }

    private void copySetup() {
        String commands = setupCommands(currentUri());
        boolean copied = false;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(commands), null);
            copied = true;
        } catch (RuntimeException e) {
            // Headless or restricted clipboard: the commands stay visible in the status area.
        }
        setStatus((copied ? "Copied to clipboard:\n" : "Clipboard unavailable — select and copy:\n")
                + commands, false);
        setCaretTop(status);
    }

    private void showHealth(String result) {
        boolean ok = result != null && result.startsWith("ok");
        setStatus(result == null ? "health check returned nothing" : "health check: " + result, !ok);
        setCaretTop(status);
    }

    private String currentUri() {
        return "http://" + bindField.getText().trim() + ":" + portField.getText().trim();
    }

    private String setupCommands(String uri) {
        String token = new String(tokenField.getPassword());
        return "export BURP_BRIDGE_URL=" + uri + "\n"
                + "export BURP_BRIDGE_TOKEN=" + (token.isEmpty() ? "<the token above / from its source>" : token);
    }

    private void state(String text, Color color) {
        stateLabel.setText(text);
        stateLabel.setForeground(color);
    }

    private void setStatus(String text, boolean problem) {
        status.setText(text);
        status.setBackground(problem ? new Color(255, 236, 236) : root.getBackground());
        setCaretTop(status);
    }

    private static void setCaretTop(JTextArea area) {
        area.setCaretPosition(0);
    }

    private synchronized void noteActivity(String line) {
        if (activityLines.size() >= ACTIVITY_LINES) {
            activityLines.poll();
        }
        activityLines.add(line == null || line.isEmpty() ? " " : line);
    }

    private void apply() {
        String problem = listener.apply(new String(tokenField.getPassword()), bindField.getText(),
                portField.getText(), rateField.getText());
        if (problem != null) {
            setStatus(problem, true);
        }
    }

    // ------------------------------------------------------------- headless access (self-test)

    public void setFields(String token, String bind, String port, String rate) {
        tokenField.setText(token);
        bindField.setText(bind);
        portField.setText(port);
        rateField.setText(rate);
    }

    public String tokenText() {
        return new String(tokenField.getPassword());
    }

    public void clickApply() {
        applyButton.doClick(0);
    }

    public void clickGenerate() {
        generateButton.doClick(0);
    }

    public void clickCopy() {
        copyButton.doClick(0);
    }

    public void clickHealth() {
        healthButton.doClick(0);
    }

    public String statusText() {
        return status.getText();
    }

    public String stateText() {
        return stateLabel.getText();
    }

    public String tokenNoteText() {
        return tokenNote.getText();
    }

    public String activityText() {
        return activity.getText();
    }

    /** Deterministic tail snapshot (no Swing involvement) — what the self-test asserts. */
    public synchronized String activityTail() {
        StringBuilder text = new StringBuilder();
        for (String l : activityLines) {
            text.append(l).append('\n');
        }
        return text.toString();
    }
}
