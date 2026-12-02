# ADR 0006: TypeScript Fluent DSL Frontend and Thin IaC Adapters

Status: Accepted
Date: 2026-12-02

## Context

Designing and maintaining a bespoke text syntax (custom lexer, parser, formatter, IDE LSP) slows iteration and produces lower-quality output from AI coding agents compared to idioms heavily represented in training data. Meanwhile, two of our three target IaC platforms (Pulumi and Alchemy.run) are TypeScript-native.

## Decision

- The canonical v0.1 frontend is a strongly typed **TypeScript fluent DSL** (`packages/dsl`, `@polyscript/dsl`) executed via **Bun** to produce pure `policy-spec.v1.json`.
- DSL input types and `PolicyBundle` adapter types are generated from `crates/polyscript-ir` JSON Schemas so Rust remains the single source of truth.
- **Terraform/OpenTofu** (`crates/polyscript-emit-tf`) emits deterministic `*.tf.json` files (avoiding HCL escaping/formatting fragility).
- **Pulumi** (`packages/pulumi`) ships a thin `ComponentResource` runtime adapter consuming `PolicyBundle` JSON directly (verified offline via `tsc --strict` and `pulumi.runtime.setMocks`).
- **Alchemy.run** (`packages/alchemy`) ships a thin Effect-native Stack/Module adapter consuming `PolicyBundle` JSON (verified offline via `tsc --strict` and mock Effect `Layer`s), providing typed custom Effect resource handlers where Alchemy lacks native org-governance wrappers.

## Consequences

- Humans and agents get full TypeScript typechecking, autocomplete, and familiar fluent builder ergonomics on day one.
- Pulumi and Alchemy users can compose Polyscript guardrails directly into existing TypeScript stacks without fragile TS code generation.
- If a declarative text frontend (HCL/CUE/YAML) is ever desired later, it plugs straight into `policy-spec.v1.json` without touching `polyscript-core`.
