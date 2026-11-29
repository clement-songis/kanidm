// Small UI behaviours (navigation, dialogs, toasts, form validation, copy).
// Inline handlers are blocked by the CSP, so everything is delegated from here.

(function () {
    function openDialog(id) {
        const dialog = document.getElementById(id);
        if (dialog && typeof dialog.showModal === "function" && !dialog.open) {
            dialog.showModal();
        }
    }

    function autoOpenDialogs(root) {
        root.querySelectorAll("dialog[data-auto-open]").forEach((dialog) => {
            if (!dialog.open) dialog.showModal();
        });
    }

    function scheduleToastDismissal(root) {
        root.querySelectorAll(".toast[data-autohide]").forEach((toast) => {
            if (toast.dataset.scheduled) return;
            toast.dataset.scheduled = "1";
            setTimeout(() => toast.remove(), 6000);
        });
    }

    function markCurrentNavLink() {
        const path = window.location.pathname;
        document.querySelectorAll(".topnav-links a").forEach((link) => {
            const prefixes = (link.dataset.navMatch ?? link.getAttribute("href") ?? "").split(" ");
            const current = prefixes.some((p) => p && (path === p || path.startsWith(p + "/")));
            if (current) link.setAttribute("aria-current", "page");
            else link.removeAttribute("aria-current");
        });
    }

    function onLoad(root) {
        markCurrentNavLink();
        autoOpenDialogs(root);
        scheduleToastDismissal(root);
    }

    document.addEventListener("click", (event) => {
        const target = event.target;
        if (!(target instanceof Element)) return;

        const toggle = target.closest("[data-nav-toggle]");
        if (toggle) {
            const nav = document.getElementById(toggle.getAttribute("aria-controls"));
            const open = toggle.getAttribute("aria-expanded") !== "true";
            toggle.setAttribute("aria-expanded", String(open));
            nav?.classList.toggle("open", open);
            return;
        }

        const opener = target.closest("[data-dialog-open]");
        if (opener) {
            event.preventDefault();
            openDialog(opener.dataset.dialogOpen);
            return;
        }

        const closer = target.closest("[data-dialog-close]");
        if (closer) {
            closer.closest("dialog")?.close();
            return;
        }

        if (target instanceof HTMLDialogElement && target.classList.contains("modal")) {
            // Click on the backdrop (outside the dialog box).
            const rect = target.getBoundingClientRect();
            const inside =
                event.clientX >= rect.left &&
                event.clientX <= rect.right &&
                event.clientY >= rect.top &&
                event.clientY <= rect.bottom;
            if (!inside && !target.hasAttribute("data-static")) target.close();
            return;
        }

        const dismiss = target.closest("[data-dismiss='toast']");
        if (dismiss) {
            dismiss.closest(".toast")?.remove();
            return;
        }

        const copy = target.closest("[data-copy-target]");
        if (copy) {
            const source = document.getElementById(copy.dataset.copyTarget);
            const text = source ? (source.value ?? source.textContent).trim() : "";
            if (!text || !navigator.clipboard) return;
            navigator.clipboard.writeText(text).then(() => {
                const label = copy.querySelector("[data-copy-label]") ?? copy;
                const previous = label.textContent;
                label.textContent = "Copied";
                setTimeout(() => (label.textContent = previous), 1500);
            });
        }
    });

    // The htmx-config "responseHandling" meta is htmx 2 syntax; htmx 1.9 drops 403
    // bodies, which carry the permission denied toast.
    document.addEventListener("htmx:beforeSwap", (event) => {
        if (event.detail.xhr.status === 403) {
            event.detail.shouldSwap = true;
            event.detail.isError = false;
        }
    });

    document.addEventListener("DOMContentLoaded", () => onLoad(document));
    document.addEventListener("htmx:load", (event) => onLoad(event.target));

    if (window.htmx) {
        // Blocks htmx submission of invalid forms and shows native validation state.
        htmx.defineExtension("form-validation", {
            onEvent: function (name, evt) {
                const form = evt.detail.elt;
                // htmx propagates attributes onto children such as buttons; only act on forms.
                if (form.tagName !== "FORM" || form.hasAttribute("hx-trigger")) return;

                form.setAttribute("hx-trigger", "validSubmit");
                form.addEventListener(
                    "submit",
                    function (event) {
                        event.preventDefault();
                        event.stopPropagation();
                        if (form.checkValidity()) {
                            htmx.trigger(form, "validSubmit");
                        } else {
                            form.querySelector(":invalid")?.focus();
                        }
                        form.classList.add("was-validated");
                    },
                    false,
                );
            },
        });
    }
})();
