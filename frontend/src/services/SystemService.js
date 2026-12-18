import axios from 'axios';

const ENDPOINTS = {
  info: `/api/system/info`,
  hostname: `/api/system/hostname`,
  camera: `/api/system/camera`,
  reboot: `/api/system/reboot`,
};

export default {
  async getSystemInfo() {
    return axios.get(ENDPOINTS.info);
  },

  async changeHostname(hostname) {
    return axios.post(ENDPOINTS.hostname, { hostname });
  },

  async getCamera() {
    return axios.get(ENDPOINTS.camera);
  },

  async setCamera(cam0, cam1) {
    return axios.post(ENDPOINTS.camera, { cam0, cam1 });
  },

  async reboot() {
    return axios.post(ENDPOINTS.reboot);
  },
};
