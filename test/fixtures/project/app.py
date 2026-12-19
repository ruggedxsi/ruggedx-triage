from transformers import AutoModelForCausalLM, pipeline

m = AutoModelForCausalLM.from_pretrained("acme/tiny-model", revision="0123456789abcdef0123456789abcdef01234567")
chat = pipeline("text-generation", model="acme/chat-model")
local = AutoModelForCausalLM.from_pretrained("./models/local")
also_local = AutoModelForCausalLM.from_pretrained("checkpoints/run-1")
# FIXTURE-PRIVATE-MARKER-7c1e (source code is never sent)
