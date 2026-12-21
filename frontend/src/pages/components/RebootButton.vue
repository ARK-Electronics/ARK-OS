<template>
  <span class="reboot">
    <button class="reboot-button" :class="{ highlight }" :disabled="phase !== 'idle'" @click="phase = 'confirm'">
      <i class="fas fa-power-off"></i>
      <span>Reboot</span>
    </button>

    <transition name="modal">
      <div v-if="phase !== 'idle'" class="modal-overlay" @click.self="cancel">
        <div class="modal-dialog">
          <div class="modal-header">
            <h3>{{ phase === 'confirm' || phase === 'sending' ? 'Reboot the Device' : 'Rebooting' }}</h3>
            <button v-if="phase === 'confirm' || phase === 'timeout'" class="close-btn" @click="cancel">
              <i class="fas fa-times"></i>
            </button>
          </div>

          <div class="modal-body">
            <template v-if="phase === 'confirm' || phase === 'sending'">
              <div class="warning-icon"><i class="fas fa-exclamation-triangle"></i></div>
              <p>Reboot the device now?</p>
              <p class="warning-text">
                The web UI, MAVLink routing and video stop until it's back, usually within a
                minute or two.
              </p>
              <p v-if="error" class="error-text">{{ error }}</p>
            </template>
            <template v-else-if="phase === 'waiting'">
              <i class="fas fa-spinner fa-spin wait-icon"></i>
              <p>This page reloads when the device is back.</p>
            </template>
            <template v-else>
              <div class="warning-icon"><i class="fas fa-exclamation-triangle"></i></div>
              <p>The device isn't back after {{ timeoutMinutes }} minutes. Check its power and network.</p>
            </template>
          </div>

          <div v-if="phase === 'confirm' || phase === 'sending'" class="modal-footer">
            <button class="btn-cancel" @click="cancel">Cancel</button>
            <button class="btn-confirm" :disabled="phase === 'sending'" @click="reboot">
              <i v-if="phase === 'sending'" class="fas fa-spinner fa-spin"></i>
              <span>Reboot</span>
            </button>
          </div>
        </div>
      </div>
    </transition>
  </span>
</template>

<script>
import axios from 'axios';
import SystemService from '@/services/SystemService';

const POLL_MS = 3000;
const TIMEOUT_MS = 5 * 60 * 1000;

export default {
  name: 'RebootButton',
  props: {
    // Draws the button as the next step, such as after a change that needs a reboot.
    highlight: {
      type: Boolean,
      default: false
    }
  },
  data() {
    return {
      phase: 'idle', // idle | confirm | sending | waiting | timeout
      error: '',
      pollTimer: null,
      timeoutMinutes: TIMEOUT_MS / 60000
    };
  },
  beforeUnmount() {
    clearTimeout(this.pollTimer);
  },
  methods: {
    cancel() {
      if (this.phase === 'confirm' || this.phase === 'timeout') {
        this.phase = 'idle';
        this.error = '';
      }
    },
    async reboot() {
      this.phase = 'sending';
      this.error = '';
      try {
        await SystemService.reboot();
      } catch (error) {
        this.error = error.response?.data?.message || error.response?.data?.detail || error.message;
        this.phase = 'confirm';
        return;
      }
      this.phase = 'waiting';
      this.waitForReturn(Date.now(), false);
    },
    // The device answers for a moment after the request, so it counts as back only
    // once it has stopped answering and answers again.
    waitForReturn(startedAt, wentDown) {
      this.pollTimer = setTimeout(async () => {
        let up = false;
        try {
          await axios.get('/api/system/info', { timeout: 2500 });
          up = true;
        } catch (error) {
          up = false;
        }
        if (up && wentDown) {
          window.location.reload();
          return;
        }
        if (Date.now() - startedAt > TIMEOUT_MS) {
          this.phase = 'timeout';
          return;
        }
        this.waitForReturn(startedAt, wentDown || !up);
      }, POLL_MS);
    }
  }
};
</script>

<style scoped>
.reboot-button {
  padding: 10px 20px;
  background: #f5f5f5;
  color: var(--ark-color-black);
  border: 1px solid #d0d0d0;
  border-radius: 6px;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  transition: all 0.2s;
}

.reboot-button:hover:not(:disabled) {
  background: #e8e8e8;
}

.reboot-button.highlight {
  background: var(--ark-color-orange);
  border-color: var(--ark-color-orange);
  color: white;
}

.reboot-button:disabled {
  cursor: not-allowed;
  opacity: 0.6;
}

.modal-overlay {
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(0, 0, 0, 0.5);
  display: flex;
  align-items: center;
  justify-content: center;
  z-index: 1000;
}

.modal-dialog {
  background: white;
  border-radius: 12px;
  width: 90%;
  max-width: 500px;
  box-shadow: 0 10px 40px rgba(0, 0, 0, 0.2);
}

.modal-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 20px;
  border-bottom: 1px solid #e0e0e0;
}

.modal-header h3 {
  margin: 0;
  font-size: 1.3rem;
  color: var(--ark-color-black);
}

.close-btn {
  background: none;
  border: none;
  font-size: 1.2rem;
  color: #666;
  cursor: pointer;
  padding: 4px 8px;
}

.modal-body {
  padding: 24px;
  text-align: center;
}

.modal-body p {
  margin: 12px 0;
  color: #333;
  line-height: 1.5;
}

.warning-icon,
.wait-icon {
  font-size: 3rem;
  margin-bottom: 16px;
}

.warning-icon {
  color: var(--ark-color-orange);
}

.wait-icon {
  color: var(--ark-color-blue);
}

.warning-text {
  color: var(--ark-color-grey);
  font-size: 0.95rem;
}

.error-text {
  color: #c62828;
}

.modal-footer {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
  padding: 16px 20px;
  border-top: 1px solid #e0e0e0;
}

.btn-cancel,
.btn-confirm {
  padding: 8px 20px;
  border: none;
  border-radius: 6px;
  font-weight: 500;
  cursor: pointer;
  display: flex;
  align-items: center;
  gap: 6px;
}

.btn-cancel {
  background: #f5f5f5;
  color: #666;
}

.btn-confirm {
  background: var(--ark-color-orange);
  color: white;
}

.btn-confirm:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}
</style>
