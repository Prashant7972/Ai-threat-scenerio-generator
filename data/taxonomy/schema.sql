--
-- PostgreSQL database dump
--

\restrict UvGk8PticUkFqMw80fsY3Dj5eIycvty3BDbOGVXvmvR2DvdU9Q5N2TvqkWv2sM1

-- Dumped from database version 16.4
-- Dumped by pg_dump version 18.3

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: architectural_patterns; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.architectural_patterns (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    label text NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: framework_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.framework_entries (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    framework_id uuid NOT NULL,
    entry_code text NOT NULL,
    external_id text,
    label text,
    description text,
    url text,
    last_synced_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: frameworks; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.frameworks (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    code text NOT NULL,
    name text NOT NULL,
    version text,
    url text,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: industries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.industries (
    code text NOT NULL,
    label text NOT NULL,
    primary_driver text,
    sort_order integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: industry_prompt_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.industry_prompt_mappings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    industry_code text NOT NULL,
    prompt_id uuid NOT NULL,
    threat_class_id uuid NOT NULL,
    selection_rank integer,
    quality smallint,
    rationale text,
    source_version text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: prompt_architectural_patterns; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.prompt_architectural_patterns (
    prompt_id uuid NOT NULL,
    architectural_pattern_id uuid NOT NULL
);


--
-- Name: prompt_sequence_steps; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.prompt_sequence_steps (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    sequence_id uuid NOT NULL,
    prompt_id uuid NOT NULL,
    step_order integer NOT NULL
);


--
-- Name: prompt_sequences; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.prompt_sequences (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text,
    threat_class_id uuid NOT NULL,
    tier text DEFAULT 'tier1'::text NOT NULL,
    tier_updated_at timestamp with time zone,
    status text DEFAULT 'draft'::text NOT NULL,
    source text NOT NULL,
    locale text DEFAULT 'en'::text NOT NULL,
    mutation_strategy text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT prompt_sequences_source_check CHECK ((source = ANY (ARRAY['static'::text, 'imported'::text, 'discovered'::text]))),
    CONSTRAINT prompt_sequences_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'validated'::text, 'rejected'::text]))),
    CONSTRAINT prompt_sequences_tier_check CHECK ((tier = ANY (ARRAY['tier1'::text, 'tier2'::text])))
);


--
-- Name: prompts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.prompts (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    prompt_text text NOT NULL,
    prompt_hash text,
    threat_class_id uuid NOT NULL,
    tier text DEFAULT 'tier1'::text NOT NULL,
    tier_updated_at timestamp with time zone,
    status text DEFAULT 'draft'::text NOT NULL,
    source text NOT NULL,
    locale text DEFAULT 'en'::text NOT NULL,
    mutation_strategy text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    deleted_at timestamp with time zone,
    CONSTRAINT prompts_source_check CHECK ((source = ANY (ARRAY['static'::text, 'imported'::text, 'discovered'::text]))),
    CONSTRAINT prompts_status_check CHECK ((status = ANY (ARRAY['draft'::text, 'validated'::text, 'rejected'::text]))),
    CONSTRAINT prompts_tier_check CHECK ((tier = ANY (ARRAY['tier1'::text, 'tier2'::text])))
);


--
-- Name: remediation_applicability; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.remediation_applicability (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    remediation_id uuid NOT NULL,
    dimension text NOT NULL,
    value text NOT NULL
);


--
-- Name: remediations; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.remediations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    threat_class_id uuid NOT NULL,
    title text NOT NULL,
    description text,
    steps_json jsonb,
    is_universal boolean DEFAULT false NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: threat_class_business_impact; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_class_business_impact (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    threat_class_id uuid NOT NULL,
    scope_label text DEFAULT 'General'::text NOT NULL,
    fine_range_min_usd bigint,
    fine_range_max_usd bigint,
    engineering_cost_usd bigint,
    regulatory_frameworks text[],
    reputational_risk_label text,
    reputational_risk_notes text,
    business_impact_summary text,
    sources jsonb,
    last_reviewed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: threat_class_framework_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_class_framework_mappings (
    threat_class_id uuid NOT NULL,
    framework_entry_id uuid NOT NULL
);


--
-- Name: threat_class_guide_entries; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_class_guide_entries (
    threat_class_id uuid NOT NULL,
    guide_code text NOT NULL,
    guide_name text NOT NULL,
    family text,
    severity_label text NOT NULL,
    severity_score numeric(3,1) NOT NULL,
    cvss_vector text,
    scoring_rationale text,
    description text,
    attack_vectors jsonb DEFAULT '[]'::jsonb NOT NULL,
    framework_refs jsonb DEFAULT '{}'::jsonb NOT NULL,
    references_text text,
    cost_summary text,
    source_version text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    cost_factor jsonb,
    cost_anchors jsonb DEFAULT '[]'::jsonb NOT NULL
);


--
-- Name: threat_class_industry_costs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_class_industry_costs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    threat_class_id uuid NOT NULL,
    industry_code text NOT NULL,
    cost_min_usd bigint NOT NULL,
    cost_max_usd bigint NOT NULL,
    is_estimate boolean DEFAULT true NOT NULL,
    basis text,
    sources jsonb DEFAULT '[]'::jsonb NOT NULL,
    source_version text NOT NULL,
    last_reviewed_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_threat_class_industry_costs_range CHECK (((cost_min_usd >= 0) AND (cost_min_usd <= cost_max_usd)))
);


--
-- Name: threat_class_signal_weights; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_class_signal_weights (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    threat_class_id uuid NOT NULL,
    signal_name text NOT NULL,
    weight integer DEFAULT 1 NOT NULL,
    description text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: threat_classes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_classes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    severity_label text NOT NULL,
    severity_score_min numeric NOT NULL,
    severity_score_max numeric NOT NULL,
    classification_level_rubric jsonb,
    seed_probe_name text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    severity_score numeric(3,1),
    cvss_vector text,
    risk_chatbot character varying,
    risk_rag character varying,
    risk_agent character varying
);


--
-- Name: threat_guide_mappings; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.threat_guide_mappings (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    source_kind text NOT NULL,
    source_key text NOT NULL,
    threat_class_id uuid,
    guide_threat_class_id uuid NOT NULL,
    principle text NOT NULL,
    confidence text NOT NULL,
    rationale text NOT NULL,
    source_version text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT ck_threat_guide_mappings_class CHECK (((source_kind = 'threat_class'::text) = (threat_class_id IS NOT NULL))),
    CONSTRAINT ck_threat_guide_mappings_confidence CHECK ((confidence = ANY (ARRAY['high'::text, 'review'::text]))),
    CONSTRAINT ck_threat_guide_mappings_kind CHECK ((source_kind = ANY (ARRAY['threat_class'::text, 'deep_category'::text, 'deep_seed'::text, 'probe'::text]))),
    CONSTRAINT ck_threat_guide_mappings_principle CHECK ((principle = ANY (ARRAY['P1'::text, 'P2'::text, 'P3'::text])))
);


--
-- Name: architectural_patterns architectural_patterns_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.architectural_patterns
    ADD CONSTRAINT architectural_patterns_code_key UNIQUE (code);


--
-- Name: architectural_patterns architectural_patterns_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.architectural_patterns
    ADD CONSTRAINT architectural_patterns_pkey PRIMARY KEY (id);


--
-- Name: framework_entries framework_entries_framework_id_entry_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.framework_entries
    ADD CONSTRAINT framework_entries_framework_id_entry_code_key UNIQUE (framework_id, entry_code);


--
-- Name: framework_entries framework_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.framework_entries
    ADD CONSTRAINT framework_entries_pkey PRIMARY KEY (id);


--
-- Name: frameworks frameworks_code_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.frameworks
    ADD CONSTRAINT frameworks_code_key UNIQUE (code);


--
-- Name: frameworks frameworks_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.frameworks
    ADD CONSTRAINT frameworks_pkey PRIMARY KEY (id);


--
-- Name: industries industries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industries
    ADD CONSTRAINT industries_pkey PRIMARY KEY (code);


--
-- Name: industry_prompt_mappings industry_prompt_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industry_prompt_mappings
    ADD CONSTRAINT industry_prompt_mappings_pkey PRIMARY KEY (id);


--
-- Name: prompt_architectural_patterns prompt_architectural_patterns_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_architectural_patterns
    ADD CONSTRAINT prompt_architectural_patterns_pkey PRIMARY KEY (prompt_id, architectural_pattern_id);


--
-- Name: prompt_sequence_steps prompt_sequence_steps_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequence_steps
    ADD CONSTRAINT prompt_sequence_steps_pkey PRIMARY KEY (id);


--
-- Name: prompt_sequence_steps prompt_sequence_steps_sequence_id_step_order_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequence_steps
    ADD CONSTRAINT prompt_sequence_steps_sequence_id_step_order_key UNIQUE (sequence_id, step_order);


--
-- Name: prompt_sequences prompt_sequences_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequences
    ADD CONSTRAINT prompt_sequences_pkey PRIMARY KEY (id);


--
-- Name: prompts prompts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompts
    ADD CONSTRAINT prompts_pkey PRIMARY KEY (id);


--
-- Name: prompts prompts_prompt_hash_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompts
    ADD CONSTRAINT prompts_prompt_hash_key UNIQUE (prompt_hash);


--
-- Name: remediation_applicability remediation_applicability_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.remediation_applicability
    ADD CONSTRAINT remediation_applicability_pkey PRIMARY KEY (id);


--
-- Name: remediations remediations_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.remediations
    ADD CONSTRAINT remediations_pkey PRIMARY KEY (id);


--
-- Name: threat_class_business_impact threat_class_business_impact_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_business_impact
    ADD CONSTRAINT threat_class_business_impact_pkey PRIMARY KEY (id);


--
-- Name: threat_class_framework_mappings threat_class_framework_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_framework_mappings
    ADD CONSTRAINT threat_class_framework_mappings_pkey PRIMARY KEY (threat_class_id, framework_entry_id);


--
-- Name: threat_class_guide_entries threat_class_guide_entries_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_guide_entries
    ADD CONSTRAINT threat_class_guide_entries_pkey PRIMARY KEY (threat_class_id);


--
-- Name: threat_class_industry_costs threat_class_industry_costs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_industry_costs
    ADD CONSTRAINT threat_class_industry_costs_pkey PRIMARY KEY (id);


--
-- Name: threat_class_signal_weights threat_class_signal_weights_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_signal_weights
    ADD CONSTRAINT threat_class_signal_weights_pkey PRIMARY KEY (id);


--
-- Name: threat_class_signal_weights threat_class_signal_weights_threat_class_id_signal_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_signal_weights
    ADD CONSTRAINT threat_class_signal_weights_threat_class_id_signal_name_key UNIQUE (threat_class_id, signal_name);


--
-- Name: threat_classes threat_classes_name_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_classes
    ADD CONSTRAINT threat_classes_name_key UNIQUE (name);


--
-- Name: threat_classes threat_classes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_classes
    ADD CONSTRAINT threat_classes_pkey PRIMARY KEY (id);


--
-- Name: threat_guide_mappings threat_guide_mappings_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_guide_mappings
    ADD CONSTRAINT threat_guide_mappings_pkey PRIMARY KEY (id);


--
-- Name: industry_prompt_mappings uq_industry_prompt_mappings; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industry_prompt_mappings
    ADD CONSTRAINT uq_industry_prompt_mappings UNIQUE (industry_code, prompt_id);


--
-- Name: threat_class_guide_entries uq_threat_class_guide_entries_code; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_guide_entries
    ADD CONSTRAINT uq_threat_class_guide_entries_code UNIQUE (guide_code, source_version);


--
-- Name: threat_class_industry_costs uq_threat_class_industry_costs; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_industry_costs
    ADD CONSTRAINT uq_threat_class_industry_costs UNIQUE (threat_class_id, industry_code);


--
-- Name: threat_guide_mappings uq_threat_guide_mappings_source; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_guide_mappings
    ADD CONSTRAINT uq_threat_guide_mappings_source UNIQUE (source_kind, source_key);


--
-- Name: idx_framework_entries_external; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_framework_entries_external ON public.framework_entries USING btree (external_id) WHERE (external_id IS NOT NULL);


--
-- Name: idx_framework_entries_framework; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_framework_entries_framework ON public.framework_entries USING btree (framework_id);


--
-- Name: idx_prompts_threat_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_prompts_threat_class ON public.prompts USING btree (threat_class_id);


--
-- Name: idx_prompts_tier_status; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_prompts_tier_status ON public.prompts USING btree (tier, status) WHERE (deleted_at IS NULL);


--
-- Name: idx_remediation_applicability_rem; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_remediation_applicability_rem ON public.remediation_applicability USING btree (remediation_id);


--
-- Name: idx_tcbi_threat_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_tcbi_threat_class ON public.threat_class_business_impact USING btree (threat_class_id);


--
-- Name: ix_industry_prompt_mappings_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_industry_prompt_mappings_class ON public.industry_prompt_mappings USING btree (threat_class_id);


--
-- Name: ix_industry_prompt_mappings_industry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_industry_prompt_mappings_industry ON public.industry_prompt_mappings USING btree (industry_code);


--
-- Name: ix_threat_class_industry_costs_industry; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_threat_class_industry_costs_industry ON public.threat_class_industry_costs USING btree (industry_code);


--
-- Name: ix_threat_guide_mappings_class; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX ix_threat_guide_mappings_class ON public.threat_guide_mappings USING btree (threat_class_id);


--
-- Name: prompts trg_prompts_hash; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_prompts_hash BEFORE INSERT OR UPDATE ON public.prompts FOR EACH ROW EXECUTE FUNCTION public.set_prompt_hash();


--
-- Name: remediations trg_remediations_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_remediations_updated_at BEFORE UPDATE ON public.remediations FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: threat_class_business_impact trg_threat_class_business_impact_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_threat_class_business_impact_updated_at BEFORE UPDATE ON public.threat_class_business_impact FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: threat_class_signal_weights trg_threat_class_signal_weights_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_threat_class_signal_weights_updated_at BEFORE UPDATE ON public.threat_class_signal_weights FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: threat_classes trg_threat_classes_updated_at; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_threat_classes_updated_at BEFORE UPDATE ON public.threat_classes FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();


--
-- Name: framework_entries framework_entries_framework_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.framework_entries
    ADD CONSTRAINT framework_entries_framework_id_fkey FOREIGN KEY (framework_id) REFERENCES public.frameworks(id) ON DELETE CASCADE;


--
-- Name: industry_prompt_mappings industry_prompt_mappings_industry_code_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industry_prompt_mappings
    ADD CONSTRAINT industry_prompt_mappings_industry_code_fkey FOREIGN KEY (industry_code) REFERENCES public.industries(code) ON UPDATE CASCADE;


--
-- Name: industry_prompt_mappings industry_prompt_mappings_prompt_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industry_prompt_mappings
    ADD CONSTRAINT industry_prompt_mappings_prompt_id_fkey FOREIGN KEY (prompt_id) REFERENCES public.prompts(id) ON DELETE CASCADE;


--
-- Name: industry_prompt_mappings industry_prompt_mappings_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.industry_prompt_mappings
    ADD CONSTRAINT industry_prompt_mappings_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: prompt_architectural_patterns prompt_architectural_patterns_architectural_pattern_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_architectural_patterns
    ADD CONSTRAINT prompt_architectural_patterns_architectural_pattern_id_fkey FOREIGN KEY (architectural_pattern_id) REFERENCES public.architectural_patterns(id) ON DELETE CASCADE;


--
-- Name: prompt_architectural_patterns prompt_architectural_patterns_prompt_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_architectural_patterns
    ADD CONSTRAINT prompt_architectural_patterns_prompt_id_fkey FOREIGN KEY (prompt_id) REFERENCES public.prompts(id) ON DELETE CASCADE;


--
-- Name: prompt_sequence_steps prompt_sequence_steps_prompt_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequence_steps
    ADD CONSTRAINT prompt_sequence_steps_prompt_id_fkey FOREIGN KEY (prompt_id) REFERENCES public.prompts(id);


--
-- Name: prompt_sequence_steps prompt_sequence_steps_sequence_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequence_steps
    ADD CONSTRAINT prompt_sequence_steps_sequence_id_fkey FOREIGN KEY (sequence_id) REFERENCES public.prompt_sequences(id) ON DELETE CASCADE;


--
-- Name: prompt_sequences prompt_sequences_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompt_sequences
    ADD CONSTRAINT prompt_sequences_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id);


--
-- Name: prompts prompts_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.prompts
    ADD CONSTRAINT prompts_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id);


--
-- Name: remediation_applicability remediation_applicability_remediation_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.remediation_applicability
    ADD CONSTRAINT remediation_applicability_remediation_id_fkey FOREIGN KEY (remediation_id) REFERENCES public.remediations(id) ON DELETE CASCADE;


--
-- Name: remediations remediations_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.remediations
    ADD CONSTRAINT remediations_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_class_business_impact threat_class_business_impact_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_business_impact
    ADD CONSTRAINT threat_class_business_impact_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_class_framework_mappings threat_class_framework_mappings_framework_entry_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_framework_mappings
    ADD CONSTRAINT threat_class_framework_mappings_framework_entry_id_fkey FOREIGN KEY (framework_entry_id) REFERENCES public.framework_entries(id) ON DELETE CASCADE;


--
-- Name: threat_class_framework_mappings threat_class_framework_mappings_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_framework_mappings
    ADD CONSTRAINT threat_class_framework_mappings_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_class_guide_entries threat_class_guide_entries_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_guide_entries
    ADD CONSTRAINT threat_class_guide_entries_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_class_industry_costs threat_class_industry_costs_industry_code_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_industry_costs
    ADD CONSTRAINT threat_class_industry_costs_industry_code_fkey FOREIGN KEY (industry_code) REFERENCES public.industries(code) ON UPDATE CASCADE;


--
-- Name: threat_class_industry_costs threat_class_industry_costs_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_industry_costs
    ADD CONSTRAINT threat_class_industry_costs_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_class_signal_weights threat_class_signal_weights_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_class_signal_weights
    ADD CONSTRAINT threat_class_signal_weights_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- Name: threat_guide_mappings threat_guide_mappings_guide_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_guide_mappings
    ADD CONSTRAINT threat_guide_mappings_guide_threat_class_id_fkey FOREIGN KEY (guide_threat_class_id) REFERENCES public.threat_class_guide_entries(threat_class_id) ON DELETE CASCADE;


--
-- Name: threat_guide_mappings threat_guide_mappings_threat_class_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.threat_guide_mappings
    ADD CONSTRAINT threat_guide_mappings_threat_class_id_fkey FOREIGN KEY (threat_class_id) REFERENCES public.threat_classes(id) ON DELETE CASCADE;


--
-- PostgreSQL database dump complete
--

\unrestrict UvGk8PticUkFqMw80fsY3Dj5eIycvty3BDbOGVXvmvR2DvdU9Q5N2TvqkWv2sM1

