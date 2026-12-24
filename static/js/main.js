document.addEventListener("DOMContentLoaded", () => {
  const themeToggle = document.querySelector("[data-theme-toggle]");
  if (themeToggle) {
    const themeLabel = themeToggle.querySelector("[data-theme-label]");

    const updateThemeButton = () => {
      const isLight = document.documentElement.dataset.theme === "light";
      themeToggle.setAttribute("aria-pressed", String(isLight));
      themeToggle.setAttribute(
        "aria-label",
        isLight ? "Switch to dark mode" : "Switch to light mode",
      );
      if (themeLabel) {
        themeLabel.textContent = isLight ? "Light" : "Dark";
      }
    };

    updateThemeButton();
    themeToggle.addEventListener("click", () => {
      const nextTheme =
        document.documentElement.dataset.theme === "light" ? "dark" : "light";
      document.documentElement.dataset.theme = nextTheme;
      try {
        localStorage.setItem("webguard-theme", nextTheme);
      } catch (_error) {
        // The theme still works for this page if storage is unavailable.
      }
      updateThemeButton();
    });
  }

  const clock = document.querySelector("#system-clock");
  if (clock) {
    const updateClock = () => {
      clock.textContent = new Intl.DateTimeFormat("sv-SE", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      }).format(new Date()).replace("T", " ");
    };
    updateClock();
    window.setInterval(updateClock, 1000);
  }

  const notificationCenter = document.querySelector("[data-notification-center]");
  const notificationToggle = notificationCenter?.querySelector(
    "[data-notification-toggle]",
  );
  const notificationPanel = notificationCenter?.querySelector(
    "[data-notification-panel]",
  );
  if (
    notificationCenter instanceof HTMLElement &&
    notificationToggle instanceof HTMLButtonElement &&
    notificationPanel instanceof HTMLElement
  ) {
    const closeNotifications = () => {
      notificationPanel.hidden = true;
      notificationToggle.setAttribute("aria-expanded", "false");
    };

    notificationToggle.addEventListener("click", () => {
      const isOpening = notificationPanel.hidden;
      notificationPanel.hidden = !isOpening;
      notificationToggle.setAttribute("aria-expanded", String(isOpening));
    });
    document.addEventListener("click", (event) => {
      if (!notificationCenter.contains(event.target)) {
        closeNotifications();
      }
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape" && !notificationPanel.hidden) {
        closeNotifications();
        notificationToggle.focus();
      }
    });
  }

  document.querySelectorAll(".admin-role-form").forEach((form) => {
    const roleSelect = form.querySelector("[data-role-select]");
    const saveButton = form.querySelector("[data-save-role]");
    const editButton = form.querySelector("[data-edit-role]");
    const editIcon = editButton?.querySelector("[data-edit-icon]");
    const cancelIcon = editButton?.querySelector("[data-cancel-icon]");
    if (
      !(roleSelect instanceof HTMLSelectElement) ||
      !(saveButton instanceof HTMLButtonElement) ||
      !(editButton instanceof HTMLButtonElement) ||
      !(editIcon instanceof SVGElement) ||
      !(cancelIcon instanceof SVGElement)
    ) {
      return;
    }

    const savedRole = roleSelect.value;
    roleSelect.hidden = true;
    saveButton.hidden = true;
    editButton.addEventListener("click", () => {
      const isEditing = roleSelect.hidden;
      roleSelect.hidden = !isEditing;
      saveButton.hidden = !isEditing;
      editButton.setAttribute("aria-expanded", String(isEditing));
      editButton.setAttribute(
        "aria-label",
        isEditing ? "Cancel role edit" : "Edit role",
      );
      editButton.title = isEditing ? "Cancel role edit" : "Edit role";
      editIcon.hidden = isEditing;
      cancelIcon.hidden = !isEditing;
      if (isEditing) {
        roleSelect.focus();
      } else {
        roleSelect.value = savedRole;
      }
    });
  });

  const confirmationDialog = document.querySelector("[data-action-confirmation]");
  const confirmationTitle =
    confirmationDialog?.querySelector("[data-confirmation-title]");
  const confirmationMessage =
    confirmationDialog?.querySelector("[data-confirmation-message]");
  const confirmAction =
    confirmationDialog?.querySelector("[data-confirm-action]");
  const cancelConfirmation =
    confirmationDialog?.querySelector("[data-cancel-confirmation]");

  if (
    confirmationDialog instanceof HTMLDialogElement &&
    confirmationTitle instanceof HTMLElement &&
    confirmationMessage instanceof HTMLElement &&
    confirmAction instanceof HTMLButtonElement &&
    cancelConfirmation instanceof HTMLButtonElement
  ) {
    let pendingAction = null;
    let bypassConfirmation = false;

    const showConfirmation = (
      form,
      submitter,
      title,
      message,
      confirmLabel,
      isDangerous,
    ) => {
      pendingAction = { form, submitter };
      confirmationTitle.textContent = title;
      confirmationMessage.textContent = message;
      confirmAction.textContent = confirmLabel;
      confirmAction.classList.toggle("is-danger", isDangerous);
      confirmationDialog.showModal();
    };

    document.querySelectorAll(".admin-role-form").forEach((form) => {
      form.addEventListener("submit", (event) => {
        if (bypassConfirmation) {
          bypassConfirmation = false;
          return;
        }

        const submitter = event.submitter;
        if (
          !(submitter instanceof HTMLButtonElement) ||
          !submitter.matches("[data-account-status-action]") ||
          submitter.dataset.suspended === "true"
        ) {
          return;
        }

        event.preventDefault();
        const username = submitter.dataset.accountName || "this account";
        showConfirmation(
          form,
          submitter,
          "Suspend account?",
          `Suspend ${username}? They will no longer be able to sign in.`,
          "Suspend",
          true,
        );
      });
    });

    document.querySelectorAll(".logout-form").forEach((form) => {
      form.addEventListener("submit", (event) => {
        if (bypassConfirmation) {
          bypassConfirmation = false;
          return;
        }

        event.preventDefault();
        showConfirmation(
          form,
          event.submitter,
          "Sign out?",
          "Are you sure you want to sign out?",
          "Sign out",
          false,
        );
      });
    });

    document.querySelectorAll("form[data-confirm]").forEach((form) => {
      form.addEventListener("submit", (event) => {
        if (bypassConfirmation) {
          bypassConfirmation = false;
          return;
        }

        event.preventDefault();
        showConfirmation(
          form,
          event.submitter,
          form.dataset.confirmTitle || "Confirm action?",
          form.dataset.confirmMessage || "Are you sure?",
          "Confirm",
          false,
        );
      });
    });

    cancelConfirmation.addEventListener("click", () => {
      confirmationDialog.close();
    });
    confirmAction.addEventListener("click", () => {
      const action = pendingAction;
      pendingAction = null;
      confirmationDialog.close();
      if (!action) {
        return;
      }

      bypassConfirmation = true;
      action.form.requestSubmit(action.submitter || undefined);
    });
    confirmationDialog.addEventListener("close", () => {
      pendingAction = null;
    });
    confirmationDialog.addEventListener("click", (event) => {
      if (event.target === confirmationDialog) {
        confirmationDialog.close();
      }
    });
  }

  const scanForm = document.querySelector(".scan-form");
  if (scanForm) {
    scanForm.addEventListener("submit", () => {
      const button = scanForm.querySelector("button[type='submit']");
      if (button && scanForm.checkValidity()) {
        button.disabled = true;
        button.textContent = "Analyzing...";
      }
    });
  }

  document.querySelectorAll(".password-visibility-toggle").forEach((toggle) => {
    toggle.addEventListener("click", () => {
      const inputId = toggle.getAttribute("aria-controls");
      const passwordInput = inputId ? document.getElementById(inputId) : null;
      if (!(passwordInput instanceof HTMLInputElement)) {
        return;
      }

      const isVisible = passwordInput.type === "text";
      passwordInput.type = isVisible ? "password" : "text";
      toggle.setAttribute("aria-pressed", String(!isVisible));
      toggle.setAttribute(
        "aria-label",
        isVisible ? "Show password" : "Hide password",
      );
    });
  });

  document.querySelectorAll("[data-open-verdict-summary]").forEach((button) => {
    button.addEventListener("click", () => {
      const dialogId = button.getAttribute("aria-controls");
      const dialog = dialogId ? document.getElementById(dialogId) : null;
      if (dialog instanceof HTMLDialogElement) {
        dialog.scrollTop = 0;
        dialog.showModal();
      }
    });
  });

  document.querySelectorAll(".verdict-summary-dialog").forEach((dialog) => {
    if (!(dialog instanceof HTMLDialogElement)) {
      return;
    }

    dialog
      .querySelector("[data-close-verdict-summary]")
      ?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) {
        dialog.close();
      }
    });
  });

  document.querySelectorAll("[data-open-evidence-review]").forEach((button) => {
    button.addEventListener("click", () => {
      const dialogId = button.getAttribute("aria-controls");
      const dialog = dialogId ? document.getElementById(dialogId) : null;
      if (dialog instanceof HTMLDialogElement) {
        dialog.showModal();
      }
    });
  });

  document.querySelectorAll(".evidence-review-dialog").forEach((dialog) => {
    if (!(dialog instanceof HTMLDialogElement)) {
      return;
    }

    dialog
      .querySelector("[data-close-evidence-review]")
      ?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) {
        dialog.close();
      }
    });
  });

  const openRecordId = new URLSearchParams(window.location.search).get(
    "open_record",
  );
  if (openRecordId && /^\d+$/.test(openRecordId)) {
    const dialog = document.getElementById(`evidence-review-${openRecordId}`);
    if (dialog instanceof HTMLDialogElement) {
      dialog.scrollTop = 0;
      dialog.showModal();
    }
  }

  document.querySelectorAll("[data-risk-assessment]").forEach((assessment) => {
    const verdictSelect = assessment.dataset.verdictSelectId
      ? document.getElementById(assessment.dataset.verdictSelectId)
      : null;
    let verdictTouched = false;
    if (verdictSelect instanceof HTMLSelectElement) {
      verdictSelect.addEventListener("change", () => {
        verdictTouched = true;
      });
    }

    const updateRiskAssessment = (updateVerdict) => {
      let score = 0;
      assessment.querySelectorAll(".evidence-item[data-risk-weight]").forEach((row) => {
        const weight = Number(row.dataset.riskWeight) || 0;
        const falsePositiveToggle = row.querySelector(
          "[data-false-positive-toggle]",
        );
        const isFalsePositive =
          falsePositiveToggle instanceof HTMLInputElement
            ? falsePositiveToggle.checked
            : row.dataset.falsePositive === "true";
        const points =
          row.dataset.state === "flagged" && !isFalsePositive ? weight : 0;
        score += points;
        const pointsLabel = row.querySelector("[data-risk-points]");
        if (pointsLabel) {
          pointsLabel.textContent = points ? `+${points} pts` : "0 pts";
        }
      });
      score = Math.min(score, 100);

      assessment.querySelectorAll("[data-risk-score]").forEach((scoreLabel) => {
        scoreLabel.textContent = String(score);
      });
      assessment.querySelectorAll("[data-risk-meter]").forEach((meter) => {
        meter.setAttribute("aria-valuenow", String(score));
      });
      assessment.querySelectorAll("[data-risk-meter-fill]").forEach((fill) => {
        fill.style.width = `${score}%`;
      });

      const recommendation = score ? "SUSPICIOUS" : "SAFE";
      assessment
        .querySelectorAll("[data-risk-recommendation]")
        .forEach((label) => {
          label.textContent = recommendation;
        });
      if (
        updateVerdict &&
        !verdictTouched &&
        verdictSelect instanceof HTMLSelectElement
      ) {
        verdictSelect.value = recommendation;
      }
    };

    assessment
      .querySelectorAll("[data-false-positive-toggle]")
      .forEach((toggle) => {
        toggle.addEventListener("change", () => updateRiskAssessment(true));
      });
    updateRiskAssessment(false);
  });
});
