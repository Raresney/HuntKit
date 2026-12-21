package io.huntkit.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import java.awt.Component;
import java.awt.Frame;
import java.util.ArrayList;
import java.util.List;
import javax.swing.JComboBox;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

/**
 * HuntKit for Burp: sends captured traffic to a local HuntKit bridge.
 *
 * <p>Two ways in: "Send to HuntKit" on selected items anywhere Burp shows
 * requests, and an opt-in switch that forwards in-scope proxy traffic as it
 * happens. "Send to HuntKit as evidence" stores selected pairs for a finding.
 * One way out: "Fetch drafts" opens the Repeater drafts the operator approved
 * in HuntKit. The extension never sends a request to a target; the operator
 * sends drafts from Repeater by hand.
 */
public final class HuntKitExtension implements BurpExtension {
    private static final String PREF_URL = "huntkit.bridge.url";

    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("HuntKit");
        BridgeClient client = new BridgeClient();
        Forwarder forwarder = new Forwarder(client, api.logging()::logToError);

        Drafts drafts = new Drafts(client, (host, port, secure, raw, name) ->
                api.repeater().sendToRepeater(
                        HttpRequest.httpRequest(HttpService.httpService(host, port, secure), raw), name));

        Evidence evidence = new Evidence(client);

        HuntKitTab tab = new HuntKitTab(client, forwarder, drafts,
                (url, ignored) -> api.persistence().preferences().setString(PREF_URL, url));
        tab.restore(api.persistence().preferences().getString(PREF_URL));
        api.userInterface().registerSuiteTab("HuntKit", tab);

        api.userInterface().registerContextMenuItemsProvider(new ContextMenuItemsProvider() {
            @Override
            public List<Component> provideMenuItems(ContextMenuEvent event) {
                List<HttpRequestResponse> selected = new ArrayList<>(event.selectedRequestResponses());
                event.messageEditorRequestResponse().ifPresent(m -> selected.add(m.requestResponse()));
                if (selected.isEmpty()) {
                    return List.of();
                }
                JMenuItem item = new JMenuItem("Send to HuntKit (" + selected.size() + ")");
                item.addActionListener(e -> {
                    int queued = 0;
                    for (HttpRequestResponse rr : selected) {
                        if (forwarder.offer(capture(rr.request(), rr.hasResponse() ? rr.response() : null))) {
                            queued++;
                        }
                    }
                    api.logging().logToOutput("HuntKit: queued " + queued + " item(s)");
                });
                // Count now, copy the messages only when the item is clicked.
                List<HttpRequestResponse> withResponse = new ArrayList<>();
                for (HttpRequestResponse rr : selected) {
                    if (rr.hasResponse()) {
                        withResponse.add(rr);
                    }
                }
                if (withResponse.isEmpty()) {
                    return List.of(item);
                }
                JMenuItem asEvidence = new JMenuItem("Send to HuntKit as evidence (" + withResponse.size() + ")...");
                String host = selected.get(0).request().httpService().host();
                asEvidence.addActionListener(e -> new Thread(() -> {
                    List<Capture> pairs = new ArrayList<>();
                    for (HttpRequestResponse rr : withResponse) {
                        pairs.add(capture(rr.request(), rr.response()));
                    }
                    sendEvidence(api, evidence, pairs, host);
                }, "huntkit-evidence").start());
                return List.of(item, asEvidence);
            }
        });

        api.proxy().registerResponseHandler(new ProxyResponseHandler() {
            @Override
            public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
                return ProxyResponseReceivedAction.continueWith(response);
            }

            @Override
            public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
                HttpRequest request = response.initiatingRequest();
                if (tab.live.isSelected()) {
                    if (request.isInScope()) {
                        forwarder.offer(capture(request, response));
                    } else {
                        forwarder.outOfScope.incrementAndGet();
                    }
                }
                return ProxyResponseToBeSentAction.continueWith(response);
            }
        });

        api.extension().registerUnloadingHandler(forwarder::shutdown);
        api.logging().logToOutput("HuntKit loaded. Start `huntkit godmode bridge serve`, then "
                + "HuntKit tab -> Load session.");
    }

    /** Pick a finding and kind, then store the pairs. Runs off the Swing thread. */
    private static void sendEvidence(MontoyaApi api, Evidence evidence, List<Capture> pairs, String host) {
        Frame frame = api.userInterface().swingUtils().suiteFrame();
        List<Evidence.Finding> findings;
        try {
            findings = evidence.findings();
        } catch (Exception ex) {
            tell(frame, "HuntKit: " + ex.getMessage(), JOptionPane.ERROR_MESSAGE);
            return;
        }
        if (findings.isEmpty()) {
            tell(frame, "No open findings. Open one first:\nhuntkit godmode evidence new --host " + host,
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        // Swing components are built and read on the Swing thread only.
        Object[] picked = new Object[3];
        try {
            SwingUtilities.invokeAndWait(() -> {
                JComboBox<Evidence.Finding> finding = new JComboBox<>(findings.toArray(new Evidence.Finding[0]));
                finding.setSelectedIndex(Evidence.preferred(findings, host));
                JComboBox<String> kind = new JComboBox<>(Evidence.KINDS.toArray(new String[0]));
                JTextField note = new JTextField(30);
                Object[] form = {"Finding", finding, "Kind", kind, "Note", note};
                int choice = JOptionPane.showConfirmDialog(frame, form,
                        "Send " + pairs.size() + " item(s) to HuntKit as evidence",
                        JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
                if (choice == JOptionPane.OK_OPTION) {
                    picked[0] = ((Evidence.Finding) finding.getSelectedItem()).id();
                    picked[1] = kind.getSelectedItem();
                    picked[2] = note.getText();
                }
            });
        } catch (Exception ex) {
            return;
        }
        if (picked[0] == null) {
            return;
        }
        try {
            String summary = evidence.send((String) picked[0], (String) picked[1], (String) picked[2], pairs);
            api.logging().logToOutput("HuntKit evidence " + summary);
            tell(frame, summary, JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            tell(frame, "HuntKit: " + ex.getMessage(), JOptionPane.ERROR_MESSAGE);
        }
    }

    private static void tell(Frame frame, String message, int type) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(frame, message, "HuntKit", type));
    }

    private static Capture capture(HttpRequest request, HttpResponse response) {
        byte[] resp = response == null ? null : response.toByteArray().getBytes();
        int status = response == null ? 0 : response.statusCode();
        return Capture.of(request.url(), request.method(), request.toByteArray().getBytes(), resp, status);
    }
}
