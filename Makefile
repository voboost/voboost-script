# voboost-script — build the agents bundle dex (Java/DEX runtime + agents).
#
# Makefile + javac + d8 (no Gradle). Emits one bundle dex:
#   build/voboost-agents.dex
# loaded by the implant via InMemoryDexClassLoader and entered through
# ru.voboost.agents.AgentEntry.init(String configPath).

SDK          ?= $(HOME)/Library/Android/sdk
ANDROID_JAR  ?= $(SDK)/platforms/android-34/android.jar
D8           ?= $(SDK)/build-tools/34.0.0/d8
JAVAC        ?= javac

SRC_DIR      := src/main/java
BUILD_DIR    := build
CLASSES_DIR  := $(BUILD_DIR)/classes
DEX          := $(BUILD_DIR)/voboost-agents.dex
MANIFEST     := $(BUILD_DIR)/manifest.json

JAVA_SOURCES := $(shell find $(SRC_DIR) -name '*.java' 2>/dev/null)

.PHONY: all agents clean

all: agents

# Compile Java sources against android.jar (bootclasspath), then d8 into one dex.
agents: $(DEX)

$(CLASSES_DIR)/.stamp: $(JAVA_SOURCES)
	@mkdir -p $(CLASSES_DIR)
	"$(JAVAC)" -source 8 -target 8 -bootclasspath "$(ANDROID_JAR)" \
		-d $(CLASSES_DIR) $(JAVA_SOURCES)
	@touch $@

$(DEX): $(CLASSES_DIR)/.stamp
	@mkdir -p $(BUILD_DIR)/dexout
	@find $(CLASSES_DIR) -name '*.class' > $(BUILD_DIR)/d8inputs.txt
	"$(D8)" --release --lib "$(ANDROID_JAR)" --output $(BUILD_DIR)/dexout @$(BUILD_DIR)/d8inputs.txt
	# d8 names the output classes.dex; move it to the bundle name.
	@mv $(BUILD_DIR)/dexout/classes.dex $(DEX)
	@rm -rf $(BUILD_DIR)/dexout $(BUILD_DIR)/d8inputs.txt
	@echo "built $(DEX)"

# Generate the daemon manifest (one bundle dex, two agents).
$(MANIFEST): $(DEX)
	@sha=$$(shasum -a 256 $(DEX) | cut -d' ' -f1); printf '{"version":1,"daemon":"1.0.0-beta1","agents":[{"id":"settings-menu","channel":"agents","file":"agents.dex","sha256":"%s","process":"com.qinggan.app.vehiclesetting","boot":false},{"id":"pedestrian-warning","channel":"agents","file":"agents.dex","sha256":"%s","process":"com.qinggan.systemservice","boot":false}]}' "$$sha" "$$sha" > $(MANIFEST)
	@echo "generated $(MANIFEST)"

clean:
	@rm -rf $(BUILD_DIR)
