<template>
  <div class="ark32-page">
    <iframe
      v-if="state === 'up'"
      class="ark32-frame"
      src="/ark32-configurator/"
      title="ARK32 Configurator"
    ></iframe>
    <div v-else class="ark32-message">
      <template v-if="state === 'down'">
        <h1 class="page-title">ARK32</h1>
        <p>
          The ESC Configurator service is not answering. Start <strong>ESC Configurator</strong> on the
          <router-link to="/services-page">Services</router-link> page.
        </p>
        <p class="hint">Retrying&hellip;</p>
      </template>
      <p v-else class="hint">Loading&hellip;</p>
    </div>
  </div>
</template>

<script>
// The configurator itself is ark32-configurator's own UI, served by `ark32-cli serve`
// (esc-configurator.service) under /ark32-configurator/ and framed here, so it is the same app
// as ark32.arkelectron.com with the flight controller reached through this device.
export default {
  name: 'Ark32Page',
  data() {
    return {
      state: 'loading',
      timer: null
    };
  },
  mounted() {
    this.probe();
  },
  beforeUnmount() {
    clearTimeout(this.timer);
  },
  methods: {
    async probe() {
      try {
        const response = await fetch('/ark32-configurator/api/health', { cache: 'no-store' });
        if (response.ok) {
          this.state = 'up';
          return;
        }
      } catch (error) {
        // Fall through: the service or nginx's proxy to it is down.
      }
      this.state = 'down';
      this.timer = setTimeout(this.probe, 3000);
    }
  }
};
</script>

<style scoped>
.ark32-page {
  height: 100vh;
  display: flex;
  flex-direction: column;
}

.ark32-frame {
  flex: 1;
  width: 100%;
  border: 0;
}

.ark32-message .hint {
  color: var(--ark-color-black-light, #666);
}
</style>
