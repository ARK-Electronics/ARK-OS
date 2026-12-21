<template>
  <div v-if="settings && settings.supported" class="camera-bar">
    <span class="bar-title"><i class="fas fa-camera"></i> Camera</span>

    <label v-if="settings.platform === 'jetson'" class="port">
      <span class="port-name">Overlay</span>
      <select v-model="overlay" :disabled="saving">
        <option v-if="!settings.overlay" value="">
          {{ settings.default_overlay ? `Default (${settings.default_overlay})` : 'Default' }}
        </option>
        <option v-else-if="!settings.overlays.includes(settings.overlay)" :value="settings.overlay">
          {{ settings.overlay }}
        </option>
        <option v-for="name in settings.overlays" :key="name" :value="name">{{ name }}</option>
      </select>
    </label>

    <template v-else>
      <label v-for="port in settings.ports" :key="port.port" class="port">
        <span class="port-name">{{ port.port.toUpperCase() }}</span>
        <select v-model="choice[port.port]" :disabled="saving">
          <option v-if="port.sensor === 'custom'" value="keep">Custom: {{ port.line }}</option>
          <option value="none">None</option>
          <option v-for="sensor in settings.sensors" :key="sensor.id" :value="sensor.id">{{ sensor.name }}</option>
        </select>
      </label>
    </template>

    <button class="apply-button" :disabled="!changed || saving" @click="apply">
      <i v-if="saving" class="fas fa-spinner fa-spin"></i>
      <span>Apply</span>
    </button>

    <span v-if="error" class="status error">{{ error }}</span>
    <span v-else-if="settings.reboot_required" class="status">Reboot to load the new camera driver.</span>

    <RebootButton class="reboot" :highlight="settings.reboot_required" />
  </div>
</template>

<script>
import SystemService from '@/services/SystemService';
import RebootButton from './RebootButton.vue';

// The camera drivers the device boots with. On a Raspberry Pi, config.txt names each
// CSI port's sensor, since compute modules don't auto-detect cameras. On a Jetson, one
// jetson-io overlay covers every port of the carrier. system-manager says which, and
// reports the selector unsupported elsewhere.
export default {
  name: 'CameraSettings',
  components: { RebootButton },
  data() {
    return {
      settings: null,
      choice: {},
      overlay: '',
      saving: false,
      error: ''
    };
  },
  computed: {
    changed() {
      if (this.settings.platform === 'jetson') {
        return this.overlay !== this.settings.overlay;
      }
      return this.settings.ports.some((port) => this.choice[port.port] !== this.initial(port));
    }
  },
  async mounted() {
    try {
      const response = await SystemService.getCamera();
      this.load(response.data);
    } catch (error) {
      this.settings = null;
    }
  },
  methods: {
    // A line the selector can't reproduce shows as "keep", which leaves it alone.
    initial(port) {
      return port.sensor === 'custom' ? 'keep' : port.sensor;
    },
    load(settings) {
      this.settings = settings;
      this.choice = Object.fromEntries(settings.ports.map((port) => [port.port, this.initial(port)]));
      this.overlay = settings.overlay;
    },
    async apply() {
      this.saving = true;
      this.error = '';
      try {
        const body = this.settings.platform === 'jetson'
          ? { overlay: this.overlay }
          : { cam0: this.choice.cam0, cam1: this.choice.cam1 };
        const response = await SystemService.setCamera(body);
        this.load(response.data);
      } catch (error) {
        this.error = error.response?.data?.detail || error.message;
      } finally {
        this.saving = false;
      }
    }
  }
};
</script>

<style scoped>
.camera-bar {
  flex: 0 0 auto;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 20px;
  margin-top: 16px;
  padding: 14px 20px;
  background-color: var(--ark-color-white);
  border-radius: 8px;
  box-shadow: 0 2px 10px var(--ark-color-black-shadow);
}

.bar-title {
  font-weight: 600;
  color: var(--ark-color-black);
  display: flex;
  align-items: center;
  gap: 8px;
}

.bar-title i {
  color: var(--ark-color-blue);
}

.port {
  display: flex;
  align-items: center;
  gap: 8px;
}

.port-name {
  font-weight: 500;
  color: var(--ark-color-grey);
}

.port select {
  padding: 8px 10px;
  border: 2px solid #e0e0e0;
  border-radius: 6px;
  font-size: 0.95rem;
  background: white;
}

.apply-button {
  padding: 10px 20px;
  background: var(--ark-color-blue);
  color: white;
  border: none;
  border-radius: 6px;
  font-weight: 500;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 8px;
}

.apply-button:disabled {
  background: #ccc;
  cursor: not-allowed;
  opacity: 0.6;
}

.status {
  color: var(--ark-color-orange);
  font-weight: 500;
}

.status.error {
  color: #c62828;
}

.reboot {
  margin-left: auto;
}
</style>
