"""
Use spaCy to find entities like malware names or TTPs.
We use an EntityRuler seeded from config lists for demo purposes.
"""
from typing import List, Dict
import spacy
from .config import SPACY_MODEL, MALWARE_NAMES, TTP_KEYWORDS


# Load spaCy model lazily to speed imports
_nlp = None


def reset_nlp():
    """Force reload of the spaCy model (useful after config updates)."""
    global _nlp
    _nlp = None


def get_nlp():
    global _nlp
    if _nlp is None:
        try:
            # Try to load the requested model (e.g., en_core_web_sm)
            _nlp = spacy.load(SPACY_MODEL)
        except Exception as e:
            # If model isn't available, fall back to a blank English pipeline and
            # provide a helpful message to the user about installing the model.
            print(f"Warning: could not load spaCy model '{SPACY_MODEL}': {e}")
            print("Falling back to a blank 'en' model. To install the recommended model, run:")
            print("  python -m spacy download en_core_web_sm")
            _nlp = spacy.blank("en")

        # Add an EntityRuler with patterns for malware names and TTPs.
        # We add both exact-string patterns and token-based (case-insensitive) patterns
        # to improve matching of common variants and punctuation.
        try:
            patterns = []
            # Add both literal and token-based case-insensitive patterns for malware
            for m in MALWARE_NAMES:
                # literal string pattern (preserves case-insensitive matching by spaCy)
                patterns.append({"label": "MALWARE", "pattern": m})
                # tokenized, lower-case pattern for multi-word names
                if isinstance(m, str) and len(m.split()) > 0:
                    token_pattern = [{"LOWER": token.lower()} for token in m.split()]
                    patterns.append({"label": "MALWARE", "pattern": token_pattern})

            # Add both literal and token-based case-insensitive patterns for TTPs
            for t in TTP_KEYWORDS:
                patterns.append({"label": "TTP", "pattern": t})
                if isinstance(t, str) and len(t.split()) > 0:
                    token_pattern = [{"LOWER": token.lower()} for token in t.split()]
                    patterns.append({"label": "TTP", "pattern": token_pattern})

            # Add patterns to the entity ruler via spaCy v3 factory
            if "ner" in _nlp.pipe_names:
                ruler = _nlp.add_pipe("entity_ruler", before="ner", config={"overwrite_ents": True})
            else:
                ruler = _nlp.add_pipe("entity_ruler", config={"overwrite_ents": True})
            ruler.add_patterns(patterns)
            try:
                print(f"Loaded EntityRuler with {len(patterns)} custom patterns")
            except Exception:
                pass
        except Exception as e:
            # Non-fatal: if EntityRuler cannot be added, continue with the pipeline
            print(f"Warning: could not add EntityRuler: {e}")
    return _nlp


def extract_entities(text: str) -> List[Dict]:
    """Return list of entity dicts: {text, label, start_char, end_char}"""
    nlp = get_nlp()
    doc = nlp(text)
    entities = []
    for ent in doc.ents:
        entities.append({
            "text": ent.text,
            "label": ent.label_,
            "start_char": ent.start_char,
            "end_char": ent.end_char,
        })
    return entities
