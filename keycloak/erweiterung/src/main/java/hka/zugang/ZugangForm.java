package hka.zugang;

import jakarta.ws.rs.core.MultivaluedMap;
import java.util.Map;
import jakarta.ws.rs.core.Response;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;

/**
 * Anmeldeformular wie {@link UsernamePasswordForm}, dazu das Häkchen „Passwort auch für Exchange und ILIAS“.
 * Im Modus {@code automatisch} (nur lokale Demo) ohne Häkchen: jede erfolgreiche Anmeldung, dazu ein Hinweis.
 *
 * <p>Nur wenn die Anmeldung mit Benutzername und Passwort geklappt hat ({@link FlowStatus#SUCCESS}) und das Häkchen
 * gesetzt ist, geht das Passwort an {@link ZugangVersand}: dort sofort mit dem Schlüssel der Person verschlüsselt,
 * weiter geht nur der Chiffretext. Das Passwort wird nicht gespeichert, nicht geloggt und nicht in
 * Sitzungsnotizen abgelegt.
 */
public final class ZugangForm extends UsernamePasswordForm {

    /** Name des Häkchens im Formular (login.ftl im Theme hka-zugang). */
    static final String FELD = "zugang";
    /** Attribut für das Theme: Nur wenn es gesetzt ist, zeigt login.ftl das Häkchen. */
    static final String ANGEBOT = "zugangAngebot";
    /** Attribut für das Theme im Modus automatisch: Hinweis unter dem Anmeldeknopf statt Häkchen. */
    static final String AUTOMATISCH = "zugangAutomatisch";
    /** Einstellung am Schritt im Ablauf (Authenticator-Config): {@code haekchen} (Standard) oder {@code automatisch}. */
    static final String MODUS = "modus";
    static final String MODUS_AUTOMATISCH = "automatisch";
    static final String MODUS_HAEKCHEN = "haekchen";

    private final ZugangVersand versand;

    ZugangForm(KeycloakSession session, ZugangVersand versand) {
        super(session);
        this.versand = versand;
    }

    // challenge() baut das Formular direkt mit context.form().createLoginUsernamePassword(). Der Formular-Provider
    // ist je Keycloak-Sitzung derselbe; das Attribut wird daher vorher an ihm gesetzt (ohne context.form(), das
    // jedes Mal einen neuen Zugangscode erzeugt).
    private void angebot(AuthenticationFlowContext context) {
        context.getSession().getProvider(LoginFormsProvider.class)
                .setAttribute(automatisch(context) ? AUTOMATISCH : ANGEBOT, Boolean.TRUE);
    }

    /**
     * Modus automatisch (nur lokale Demo): jede erfolgreiche Anmeldung liefert ab, ohne Häkchen. Ohne Einstellung
     * oder mit unbekanntem Wert gilt {@code haekchen}.
     */
    static boolean automatisch(AuthenticationFlowContext context) {
        AuthenticatorConfigModel config = context.getAuthenticatorConfig();
        Map<String, String> werte = config == null ? null : config.getConfig();
        return werte != null && MODUS_AUTOMATISCH.equals(werte.get(MODUS));
    }

    @Override
    protected Response challenge(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        angebot(context);
        return super.challenge(context, formData);
    }

    @Override
    protected Response challenge(AuthenticationFlowContext context, String error, String field) {
        angebot(context);
        return super.challenge(context, error, field);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formular = context.getHttpRequest().getDecodedFormParameters();
        boolean gewuenscht = automatisch(context) || "on".equals(formular.getFirst(FELD));
        String passwort = gewuenscht ? formular.getFirst("password") : null;

        super.action(context);

        if (passwort == null || passwort.isEmpty()) {
            return;
        }
        if (context.getStatus() != FlowStatus.SUCCESS || context.getUser() == null) {
            return; // falsches Passwort, gesperrt, abgebrochen: nichts senden
        }
        String sub = context.getUser().getId();
        // ID der späteren Nutzer-Sitzung (Claim sid), geprüft für Keycloak 26.4.7 (Bauplan §3)
        String sid = context.getAuthenticationSession().getParentSession().getId();
        versand.senden(sub, sid, passwort, BaoAusweis.bauen(context.getSession(), context.getRealm()));
    }
}
