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

  // { cam0, cam1 } on a Raspberry Pi, { overlay } on a Jetson.
  async setCamera(body) {
    return axios.post(ENDPOINTS.camera, body);
  },

  async reboot() {
    return axios.post(ENDPOINTS.reboot);
  },
};
