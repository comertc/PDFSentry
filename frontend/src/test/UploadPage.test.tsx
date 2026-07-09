import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { AuthProvider } from "../auth";
import { UploadPage } from "../pages/UploadPage";

vi.stubGlobal("fetch", vi.fn());

describe("UploadPage", () => {
  it("restricts chooser to PDF and explains quarantine", () => {
    render(
      <MemoryRouter>
        <AuthProvider><UploadPage /></AuthProvider>
      </MemoryRouter>,
    );
    expect(screen.getByLabelText(/choose a pdf file/i)).toHaveAttribute(
      "accept",
      ".pdf,application/pdf",
    );
    expect(screen.getByText(/quarantined before analysis/i)).toBeVisible();
    expect(document.querySelector("iframe, embed, object")).toBeNull();
  });
});

