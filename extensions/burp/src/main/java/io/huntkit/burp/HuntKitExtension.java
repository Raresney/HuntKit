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
import java.util.ArrayList;
import java.util.List;
import javax.swing.JMenuItem;

/**
 * HuntKit for Burp: sends captured traffic to a local HuntKit bridge.
 *
 * <p>Two ways in: "Send to HuntKit" on selected items anywhere Burp shows
 * requests, and an opt-in switch that forwards in-scope proxy traffic as it
 * happens. One way out: "Fetch drafts" opens the Repeater drafts the operator
 * approved in HuntKit. The extension never sends a request to a target; the
 * operator sends drafts from Repeater by hand.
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
                return List.of(item);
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
                if (tab.live.isSelected() && request.isInScope()) {
                    forwarder.offer(capture(request, response));
                }
                return ProxyResponseToBeSentAction.continueWith(response);
            }
        });

        api.extension().registerUnloadingHandler(forwarder::shutdown);
        api.logging().logToOutput("HuntKit loaded. Start `huntkit godmode bridge serve`, then "
                + "HuntKit tab -> Load session.");
    }

    private static Capture capture(HttpRequest request, HttpResponse response) {
        byte[] resp = response == null ? null : response.toByteArray().getBytes();
        int status = response == null ? 0 : response.statusCode();
        return Capture.of(request.url(), request.method(), request.toByteArray().getBytes(), resp, status);
    }
}
