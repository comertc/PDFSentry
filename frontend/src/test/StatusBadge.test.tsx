import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { StatusBadge } from "../components/StatusBadge";

describe("StatusBadge", () => {
  it("renders a text label in addition to color", () => {
    render(<StatusBadge value="ANALYSIS_FAILED" />);
    expect(screen.getByText("ANALYSIS FAILED")).toBeVisible();
  });
});

